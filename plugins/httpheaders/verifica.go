package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/httpcore"
	"go-va-continous-scanner/plugins/netguard"
)

// raccolta accumula le righe della tabella e i finding.
type raccolta struct {
	righe    []map[string]any
	findings []plugincontract.Finding
}

func (r *raccolta) ok(check, dettaglio string) {
	r.righe = append(r.righe, map[string]any{"check": check, "ok": true, "severity": "", "detail": dettaglio})
}

func (r *raccolta) problema(f plugincontract.Finding) {
	r.righe = append(r.righe, map[string]any{"check": f.Key, "ok": false, "severity": string(f.Severity), "detail": f.Title})
	r.findings = append(r.findings, f)
}

// Verifica esegue la richiesta e valuta la risposta. Ritorna sempre un esito:
// un sito irraggiungibile e' un risultato, non un guasto del nodo.
func Verifica(ctx context.Context, u *url.URL, segui, insicuro bool, timeout time.Duration, emetti bool) (map[string]any, *raccolta, *rispostaCatturata) {
	racc := &raccolta{righe: []map[string]any{}, findings: []plugincontract.Finding{}}
	res := map[string]any{"url": Pulita(u)}

	// Redirect: seguirli applica il controllo di ambito di netguard (via
	// RedirectSegui); altrimenti ci si ferma alla prima risposta e conta la
	// Location. Il corpo si legge (fino a maxCorpo) e si scarta: servono solo
	// header e cookie.
	redirect := httpcore.RedirectNessuno
	if segui {
		redirect = httpcore.RedirectSegui
	}
	client := httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      "checkmate-http-headers/0.1",
		RequestTimeout: timeout,
		Redirect:       redirect,
	})

	// Un 429/503 (ErrRallenta) non e' un guasto: la risposta c'e', se ne
	// valutano gli header. Solo l'assenza di risposta e' un errore.
	resp, err := client.Fetch(ctx, httpcore.Request{
		Method:  http.MethodGet,
		URL:     u.String(),
		Accept:  "text/html,*/*;q=0.8",
		MaxBody: maxCorpo,
	})
	if resp == nil {
		msg := "nessuna risposta"
		if err != nil {
			msg = pulisci(err)
		}
		res["error"] = fmt.Sprintf("richiesta a %s fallita: %s", netguard.Oscura(u.String()), msg)
		racc.righe = append(racc.righe, map[string]any{"check": "request", "ok": false, "severity": "", "detail": res["error"]})
		return res, racc, nil
	}

	finale := resp.Finale
	res["final_url"] = Pulita(finale)
	res["status"] = resp.Status
	salti := make([]string, 0, len(resp.Hops))
	for _, h := range resp.Hops {
		salti = append(salti, Pulita(h))
	}
	res["redirects"] = salti

	a := Analisi{
		Asset: Pulita(u), Richiesta: u, Finale: finale, Status: resp.Status,
		Header: resp.Header, Cookie: (&http.Response{Header: resp.Header}).Cookies(),
	}
	Valuta(a, res, racc)
	res["findings"] = len(racc.findings)
	var rc *rispostaCatturata
	if emetti {
		rc = catturaRisposta(finale, resp)
	}
	return res, racc, rc
}
