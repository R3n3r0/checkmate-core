package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// oggetto e' un watch validato e normalizzato.
type oggetto struct {
	watch
	chiave string
	asset  string
	// descr e' il nome leggibile dell'oggetto nei titoli.
	descr  string
	attese []string
	// tls
	host  string
	porta int
	// dns
	nome string
	tipi []string
	// http
	url    string
	regole []*regexp.Regexp
}

// opzioni e' la config validata.
type opzioni struct {
	oggetti        []*oggetto
	resolver       string
	gravita        plugincontract.Severity
	maxByte        int
	timeoutOggetto time.Duration
	timeoutTotale  time.Duration
}

// osservazione e' l'esito di un oggetto.
type osservazione struct {
	impronta string
	// dettagli sono le evidenze, senza il contenuto osservato.
	dettagli map[string]any
	err      error
}

func (changewatch) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	opz, err := validaConfig(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := applicaAttese(opz.oggetti, in.Data["expected"]); err != nil {
		return plugincontract.Output{}, err
	}
	esplicito := opz.resolver != ""
	if !esplicito {
		opz.resolver = nameserverDiSistema(resolvConf)
	}

	ctx, cancel := context.WithTimeout(ctx, opz.timeoutTotale)
	defer cancel()
	oss := osservaTutti(ctx, opz, esplicito)
	return componi(ctx, opz, oss), nil
}

// osservaTutti osserva gli oggetti, al massimo parallelo alla volta.
func osservaTutti(ctx context.Context, opz opzioni, resolverEsplicito bool) []osservazione {
	out := make([]osservazione, len(opz.oggetti))
	sem := make(chan struct{}, parallelo)
	var wg sync.WaitGroup
	for i, o := range opz.oggetti {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				out[i] = osservazione{err: ctx.Err()}
				return
			}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, opz.timeoutOggetto)
			defer cancel()
			switch o.Tipo {
			case "tls":
				out[i] = osservaTLS(cctx, o, opz.timeoutOggetto)
			case "dns":
				out[i] = osservaDNS(cctx, o, opz.resolver, resolverEsplicito, opz.timeoutOggetto)
			case "http":
				out[i] = osservaHTTP(cctx, o, opz.maxByte, opz.timeoutOggetto)
			}
		}()
	}
	wg.Wait()
	return out
}

// componi costruisce righe, finding e uscite dalle osservazioni.
func componi(ctx context.Context, opz opzioni, oss []osservazione) plugincontract.Output {
	var (
		righe      = []map[string]any{}
		findings   = []plugincontract.Finding{}
		cambi      = []map[string]any{}
		voci       = []map[string]any{}
		errori     []string
		incompleto bool
	)
	for i, o := range opz.oggetti {
		ob := oss[i]
		voce := map[string]any{"id": o.chiave, "type": o.Tipo, "target": o.descr, "expected": o.attese}
		voci = append(voci, voce)
		if ob.err != nil {
			msg := pulisci(ob.err)
			voce["status"], voce["error"] = "error", msg
			righe = append(righe, map[string]any{"id": o.chiave, "status": "error", "fingerprint": "", "detail": "non osservato — " + msg})
			errori = append(errori, o.chiave+": "+msg)
			incompleto = true
			continue
		}
		voce["fingerprint"] = ob.impronta
		for k, v := range ob.dettagli {
			voce[k] = v
		}
		breve := ob.impronta[:cifreTitolo]
		ev := map[string]any{"fingerprint": ob.impronta, "type": o.Tipo}
		for k, v := range ob.dettagli {
			ev[k] = v
		}
		f := plugincontract.Finding{Asset: o.asset, Kind: kindChangeWatch, Key: o.chiave, Severity: plugincontract.SeverityInfo}
		if o.Tipo == "tls" {
			f.Port, f.Protocol = o.porta, "tcp"
		}
		stato := "unpinned"
		switch {
		case len(o.attese) == 0:
			f.Title = fmt.Sprintf("Impronta di %s: %s", o.descr, breve)
			f.Detail = "Oggetto osservato senza impronte attese: il finding risulta cambiato nello storico quando l'impronta cambia. Per un allarme immediato, copiare l'impronta in expected."
		case contiene(o.attese, ob.impronta):
			stato = "match"
			f.Title = fmt.Sprintf("%s corrisponde all'impronta attesa (%s)", o.descr, breve)
			f.Detail = "L'impronta osservata e' fra quelle attese."
		default:
			stato = "changed"
			f.Severity = opz.gravita
			f.Title = fmt.Sprintf("%s cambiato: impronta %s diversa da quelle attese", o.descr, breve)
			f.Detail = "L'impronta osservata non e' fra quelle attese: l'oggetto e' cambiato. Se il cambio era previsto (rinnovo, migrazione, nuova versione della pagina) aggiornare expected; altrimenti verificare subito chi l'ha modificato."
			ev["expected"] = o.attese
			cambi = append(cambi, map[string]any{
				"id": o.chiave, "type": o.Tipo, "target": o.descr, "asset": o.asset,
				"expected": o.attese, "current": ob.impronta,
			})
		}
		f.Evidence = ev
		voce["status"] = stato
		righe = append(righe, map[string]any{"id": o.chiave, "status": stato, "fingerprint": breve, "detail": f.Title})
		if f.Normalize() {
			findings = append(findings, f)
		}
	}
	if ctx.Err() != nil && !incompleto {
		incompleto = true
		errori = append(errori, "tempo esaurito prima della fine delle osservazioni")
	}

	res := map[string]any{"watches": voci, "changed": len(cambi), "complete": !incompleto, "findings": len(findings)}
	if len(errori) > 0 {
		res["errors"] = errori
	}
	dati := map[string]any{"result": res}
	if len(cambi) > 0 {
		// Un cambio osservato e' certo anche se un altro oggetto non si e'
		// potuto osservare: changed parte comunque.
		dati["changed"] = map[string]any{"changes": cambi, "count": len(cambi),
			"summary": fmt.Sprintf("%d oggetti sorvegliati cambiati", len(cambi))}
	} else if !incompleto {
		dati["ok"] = true
	}
	// Con un oggetto non osservato l'uscita findings resta muta: il suo
	// finding sparirebbe e l'host lo darebbe per risolto.
	if !incompleto {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}
}
