// web-misconfig verifica su una URL gli errori di configurazione del web
// server e dell'applicazione che non dipendono da un file preciso: CORS
// permissivo (Origin arbitraria riflessa, Origin "null" accettata, wildcard
// con credenziali), metodi pericolosi dichiarati da OPTIONS e TRACE attivo,
// directory listing sulla URL e su poche directory comuni, security.txt
// assente o scaduto, pagine di errore che mostrano stack trace o versioni,
// host header injection (un host forgiato in X-Forwarded-Host & co. che il
// server riflette dentro una URL assoluta: la radice del password-reset
// poisoning).
//
// Solo richieste che non modificano nulla: GET, OPTIONS e un TRACE, che per
// definizione rispedisce la richiesta e basta. PUT, DELETE e gli altri metodi
// che scrivono non vengono MAI inviati: di quelli si legge solo cio' che il
// server dichiara nell'header Allow.
//
// Le richieste passano da netguard; di ogni risposta si leggono al massimo
// 64 KiB; i redirect non si seguono, o con follow_redirects al massimo 3 e
// solo sulla stessa origine. Se anche una sola richiesta non ha risposta il
// nodo non emette l'uscita findings: i finding aperti restano aperti.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

func (webmisconfig) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	scelti, err := scegliGruppi(cfg.Checks)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezza, err := risolviURL(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	base, err := NormalizzaURL(grezza)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	s := &scanner{
		base:           base,
		client:         nuovoClient(cfg.TLSNonVerificato, cfg.FollowRedirects),
		pausa:          time.Duration(cfg.DelayMs) * time.Millisecond,
		emettiRisposte: cfg.EmettiRisposte,
	}
	res, righe, findings, completo := s.Esegui(ctx, scelti)
	if ctx.Err() != nil && !completo {
		// Annullamento dall'esterno (o tempo scaduto): l'esito e' parziale.
		res["error"] = "esecuzione interrotta: " + pulisci(ctx.Err())
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{"result": res}
	if cfg.EmettiRisposte {
		dati["responses"] = s.risposte
	}
	// Una lista incompleta farebbe chiudere all'host i finding dei controlli
	// rimasti senza risposta: meglio non emettere l'uscita findings.
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	if errors.Is(err, context.Canceled) {
		return "annullato"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var Plugin plugincontract.Plugin = webmisconfig{}

func main() { serve.Serve(Plugin) }
