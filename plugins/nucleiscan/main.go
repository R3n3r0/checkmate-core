// nucleiscan esegue ProjectDiscovery nuclei contro un solo bersaglio (una URL
// o un host) e traduce in finding i template che hanno avuto riscontro: un
// finding web-vuln per template e matcher, e un finding cve per ogni CVE che il
// template dichiara, nella stessa forma di cve-lookup, cosi' kev-check ed
// epss-score li arricchiscono senza adattamenti.
//
// nuclei NON viene installato sull'host. Il plugin lo dichiara in Requires e
// gira solo nel rootfs dedicato, dove l'operatore ha messo il binario e i
// template:
//
//	nuclei -update-templates -update-template-dir /usr/share/nuclei-templates
//	make rootfs NAME=nuclei-scan CMDS=nuclei
//
// La directory dei template e' fissa: il plugin non scarica nulla
// (-disable-update-check) e non accetta percorsi fuori da quella directory.
//
// Come per nmap-scan nessun argomento libero arriva alla riga di comando: le
// opzioni sono tipizzate, tag e id passano da un alfabeto ristretto, e i
// protocolli che eseguono codice, aprono un browser o fanno fuzzing sono
// esclusi sempre, insieme ai template che tentano login, brute force o DoS e a
// quelli che dipendono da interactsh (OAST), spento con -no-interactsh.
//
// Con netguard_proxy le richieste HTTP di nuclei passano dal proxy netguard
// che l'host avvia per l'esecuzione (Manifest.NetguardProxy): un redirect o un
// nome che cambia risposta verso i metadata cloud viene fermato sulla
// connessione, non solo nel controllo preventivo del bersaglio.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

func (nucleiscan) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	imp, err := Valida(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviTarget(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	b, err := Bersaglio(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if info, err := os.Stat(dirTemplate); err != nil || !info.IsDir() {
		return plugincontract.Output{}, fmt.Errorf("template di nuclei assenti in %s: preparali nel rootfs (vedi la scheda nuclei-scan)", dirTemplate)
	}

	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()
	inizio := time.Now()

	res := map[string]any{"target": b.asset, "host": b.host, "templates_dir": dirTemplate}
	if nota := redirectNegati(&imp, in.NetScope); nota != "" {
		res["follow_redirects_note"] = nota
		fmt.Fprintln(os.Stderr, "nuclei-scan: "+nota)
	}
	res["follow_redirects"] = imp.seguiRedirct
	if err := verificaRete(ctx, b.host); err != nil {
		return plugincontract.Output{}, err
	}
	if _, err := sonda(ctx, b.host, b.porte); err != nil {
		// Il controllo non e' stato fatto: niente uscita findings, cosi' i
		// finding del run precedente restano aperti.
		res["reachable"] = false
		res["warning"] = fmt.Sprintf("%s non risponde sulle porte %s: nuclei non eseguito", b.host, unisci(b.porte))
		res["duration_ms"] = time.Since(inizio).Milliseconds()
		render, _ := json.Marshal(map[string]any{"rows": []any{}})
		return plugincontract.Output{Data: map[string]any{"result": res, "matches": []map[string]any{}, "cves": []string{}}, Render: render}, nil
	}
	res["reachable"] = true

	proxy, err := proxyNuclei(imp, in.Proxy)
	if err != nil {
		return plugincontract.Output{}, err
	}
	res["netguard_proxy"] = proxy != ""
	if imp.cfg.NetguardProxy && proxy == "" {
		res["netguard_proxy_note"] = "proxy non usato: con NETGUARD_BLOCK_PRIVATE nuclei applica -restrict-local-network-access"
	}

	stdout, stderr, errExec := eseguiNuclei(ctx, Argomenti(imp, b, netguard.BloccoStretto()), proxy)
	// I messaggi di nuclei possono citare il proxy: la credenziale non esce.
	stderr = senzaProxy(stderr, proxy)
	res["duration_ms"] = time.Since(inizio).Milliseconds()
	if errors.Is(errExec, errOutputTroppoGrande) {
		return plugincontract.Output{}, errExec
	}
	// Una scansione interrotta a meta' non dice nulla di cio' che non ha
	// visto: e' un errore, non un elenco parziale di finding.
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("nuclei interrotto dopo %s: alza timeout_ms o restringi i template", imp.timeout)
	}
	if errExec != nil && len(stdout) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nuclei non eseguito: %v — %s", errExec, primaRiga(stderr, b))
	}

	ris, err := Interpreta(stdout)
	if err != nil {
		return plugincontract.Output{}, err
	}
	fs, righe, cves := Finding(b, ris.Risultati, imp.findingCVE, imp.conEstratti)

	perGravita := map[string]int{}
	for _, r := range righe {
		perGravita[r["severity"].(string)]++
	}
	res["matches"] = len(righe)
	res["by_severity"] = perGravita
	res["cves"] = cves
	if ris.Scartate > 0 {
		res["skipped_lines"] = ris.Scartate
	}

	dati := map[string]any{"result": res, "matches": righe, "cves": cves}
	render, _ := json.Marshal(map[string]any{"rows": righe})

	// Come per nmap-scan: i finding si emettono solo se il controllo e' stato
	// fatto per intero. nuclei uscito con errore, o un elenco oltre i tetti,
	// lascerebbe fuori riscontri che risulterebbero risolti.
	switch {
	case errExec != nil:
		res["warning"] = "nuclei uscito con errore, finding non emessi: " + primaRiga(stderr, b)
	case ris.Troncato:
		res["warning"] = fmt.Sprintf("oltre %d risultati: finding non emessi, restringi template o gravità", maxRisultati)
	case len(fs) > maxFinding:
		res["warning"] = fmt.Sprintf("%d finding, oltre il massimo di %d: non emessi, restringi template o gravità", len(fs), maxFinding)
	default:
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func main() { serve.Serve(nucleiscan{}) }
