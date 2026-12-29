// tls-check verifica la configurazione TLS di un servizio: il certificato
// (scadenza, catena, nome, chiave, algoritmo di firma) e le versioni del
// protocollo accettate dal server.
//
// La connessione passa da netguard: la rete interna resta verificabile, gli
// endpoint di metadata cloud e il link-local no.
//
// La verifica del certificato NON fa fallire l'handshake: la si esegue a mano
// dopo, contro le radici di sistema, cosi' che un certificato scaduto o
// autofirmato diventi un finding invece di un errore del nodo. Scoprirli e'
// proprio lo scopo del plugin.
//
// Limite noto: le sonde TLS 1.0/1.1 usano crypto/tls di Go, che quelle versioni
// le offre solo se richieste esplicitamente (MinVersion) e con le sole suite
// che implementa. Un server che accetta TLS 1.0 esclusivamente con suite che Go
// non conosce (es. DHE, CAMELLIA, SEED) risulta "non accettato": la sonda puo'
// dare falsi negativi, mai falsi positivi. In modalita' FIPS (GODEBUG
// fips140=only) le sonde falliscono sempre.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

func (tlscheck) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if err := verificaLimiti(cfg); err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	host, porta, err := Bersaglio(grezzo, cfg.Porta)
	if err != nil {
		return plugincontract.Output{}, err
	}

	sni := strings.TrimSuffix(strings.TrimSpace(cfg.SNI), ".")
	if sni == "" && !eIP(host) {
		sni = strings.TrimSuffix(host, ".")
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	avviso := cfg.GiorniAvviso
	if avviso == 0 {
		avviso = avvisoDefault
	}

	v := verifica{
		Host: host, Porta: porta, SNI: sni, SNIEsplicito: strings.TrimSpace(cfg.SNI) != "",
		GiorniAvviso: avviso, Ora: adesso(), Radici: radiciDiSistema,
	}
	res, racc := Controlla(ctx, v, timeout)

	render, _ := json.Marshal(map[string]any{"rows": racc.righe})
	dati := map[string]any{"result": res}
	// Se l'handshake principale non e' riuscito non si e' verificato nulla:
	// una lista vuota farebbe credere all'host che i finding precedenti siano
	// risolti, quindi l'uscita findings resta muta.
	if res["reachable"] == true {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(racc.findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func verificaLimiti(cfg config) error {
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return fmt.Errorf("timeout_ms %d fuori scala (0-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	if cfg.Porta < 0 || cfg.Porta > 65535 {
		return fmt.Errorf("port %d fuori intervallo (1-65535)", cfg.Porta)
	}
	if cfg.GiorniAvviso < 0 || cfg.GiorniAvviso > maxGiorniAvviso {
		return fmt.Errorf("warn_days %d fuori scala (1-%d)", cfg.GiorniAvviso, maxGiorniAvviso)
	}
	if s := strings.TrimSpace(cfg.SNI); s != "" && (len(s) > maxLunghezzaNome || !nomeValido.MatchString(s)) {
		return fmt.Errorf("sni non valido: atteso un hostname")
	}
	return nil
}

func risolviHost(cfg config, dati map[string]any) (string, error) {
	if h := strings.TrimSpace(cfg.Host); h != "" {
		return h, nil
	}
	v, ok := xform.SoloValore(dati, "host")
	if !ok {
		return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.HostPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	h := strings.TrimSpace(xform.ToString(v))
	if h == "" {
		return "", fmt.Errorf("host vuoto nel dato in ingresso")
	}
	return h, nil
}

var Plugin plugincontract.Plugin = tlscheck{}

func main() { serve.Serve(Plugin) }
