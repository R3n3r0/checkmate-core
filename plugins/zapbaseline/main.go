// zapbaseline esegue OWASP ZAP in modalita' baseline contro un sito: spider
// tradizionale, attesa della scansione passiva e rapporto JSON, con
// l'Automation Framework e un piano generato dal plugin. Facoltativamente
// importa una specifica OpenAPI (da api-surface o da una URL), ridotta alle
// sole operazioni GET e HEAD. Niente active scan, niente AJAX spider, niente
// moduli di attacco: ZAP osserva le risposte alle richieste che lo spider
// farebbe comunque, e segnala cio' che vede (header mancanti, cookie senza
// flag, informazioni esposte, librerie JavaScript vulnerabili).
//
// ZAP NON viene installato sull'host. Il plugin dichiara java in Requires e
// gira solo nel rootfs dedicato, dove l'immagine Docker mette una JRE e ZAP
// con versione e add-on pinnati (vedi il Dockerfile, ZAP=1):
//
//	/opt/zap/zap.jar, /opt/zap/plugin/*.zap, /usr/bin/java
//
// Il traffico di ZAP passa SEMPRE dal proxy netguard che l'host avvia per
// l'esecuzione (Manifest.NetguardProxy): ZAP apre le connessioni da se', e
// senza il proxy un redirect o un link verso i metadata cloud uscirebbe senza
// controllo. Senza la URL del proxy il plugin non parte. La credenziale del
// proxy e la chiave API casuale di ZAP stanno in un file di configurazione
// nella directory temporanea dell'esecuzione, mai in argv.
//
// Finding dast-alert, uno per regola di ZAP e modello di path
// (<id ZAP>/<path con i segmenti variabili sostituiti>), emessi solo se ZAP
// ha completato il piano.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

func (zapbaseline) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
	specURL, err := risolviSpec(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Il proxy prima di tutto: senza, ZAP farebbe rete fuori da netguard.
	px, err := leggiProxy(in.Proxy)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if info, err := os.Stat(filepath.Join(dirZAP, "zap.jar")); err != nil || info.IsDir() {
		return plugincontract.Output{}, fmt.Errorf("ZAP assente in %s: serve l'immagine costruita con ZAP=1 (vedi la scheda zap-baseline)", dirZAP)
	}
	heap, err := verificaLimiti(imp.heap)
	if err != nil {
		return plugincontract.Output{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()
	inizio := time.Now()
	res := map[string]any{"target": b.url, "asset": b.origine, "netguard_proxy": true}
	if err := verificaRete(ctx, b.host); err != nil {
		return plugincontract.Output{}, err
	}
	if err := sonda(ctx, b.host, b.porta); err != nil {
		// Il controllo non e' stato fatto: niente uscita findings, cosi' i
		// finding del run precedente restano aperti.
		res["reachable"] = false
		res["warning"] = fmt.Sprintf("%s non risponde sulla porta %d: ZAP non eseguito", b.host, b.porta)
		res["duration_ms"] = time.Since(inizio).Milliseconds()
		render, _ := json.Marshal(map[string]any{"rows": []any{}})
		return plugincontract.Output{Data: map[string]any{"result": res, "alerts": []map[string]any{}}, Render: render}, nil
	}
	res["reachable"] = true

	lavoro, err := os.MkdirTemp("", "zap-run-")
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("directory temporanea: %w", err)
	}
	defer os.RemoveAll(lavoro)

	var spec *specRidotta
	if specURL != "" {
		spec, err = caricaSpec(ctx, specURL, filepath.Join(lavoro, "openapi.json"))
		if err != nil {
			return plugincontract.Output{}, err
		}
		res["spec"] = map[string]any{"url": netguard.Oscura(specURL), "operations": spec.Operazioni, "dropped_operations": spec.Scartate}
	}

	run, err := preparaEsecuzione(lavoro, imp, b, spec, px, heap)
	if err != nil {
		return plugincontract.Output{}, err
	}
	stdout, stderr, errExec := eseguiZAP(ctx, run)
	res["duration_ms"] = time.Since(inizio).Milliseconds()
	stderr = oscura(stderr, run.segreti)
	stdout = oscura(stdout, run.segreti)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("ZAP interrotto dopo %s: alza timeout_ms o riduci spider_minutes e passive_wait_minutes", imp.timeout)
	}

	rap, errRap := leggiRapporto(filepath.Join(lavoro, "report"))
	if errRap != nil {
		return plugincontract.Output{}, fmt.Errorf("ZAP non ha prodotto il rapporto: %v — %s", errRap, ultimaRigaUtile(stdout, stderr))
	}
	res["zap_version"] = rap.Versione
	av := Avvisi(rap, b, imp)
	righe, fs := av.Righe, av.Finding
	res["alerts"] = len(righe)
	res["by_risk"] = av.PerRischio
	if av.Scartati > 0 {
		res["filtered_alerts"] = av.Scartati
	}
	if len(av.AltriSiti) > 0 {
		res["other_sites"] = av.AltriSiti
	}

	dati := map[string]any{"result": res, "alerts": righe}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	// I finding si emettono solo se ZAP ha completato il piano: uscito con 0
	// (o 2, gli avvisi del piano, come uno spider che non trova nulla) e
	// senza troncamenti.
	codice := codiceUscita(errExec)
	switch {
	case codice != 0 && codice != 2:
		res["warning"] = fmt.Sprintf("ZAP uscito con codice %d, finding non emessi: %s", codice, ultimaRigaUtile(stdout, stderr))
	case av.Troncato:
		res["warning"] = fmt.Sprintf("oltre %d avvisi: finding non emessi, riduci la durata dello spider o escludi dei path", maxAvvisi)
	case len(fs) > maxFinding:
		res["warning"] = fmt.Sprintf("%d finding, oltre il massimo di %d: non emessi, usa group_by alert o alza min_risk", len(fs), maxFinding)
	default:
		if codice == 2 {
			res["plan_warnings"] = true
		}
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func main() { serve.Serve(zapbaseline{}) }
