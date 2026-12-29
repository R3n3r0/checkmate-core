package main

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// --- security.txt ---------------------------------------------------------

var (
	contattoSec = regexp.MustCompile(`(?im)^\s*contact\s*:\s*\S`)
	scadenzaSec = regexp.MustCompile(`(?im)^\s*expires\s*:\s*(\S+)`)
)

// adesso e' sostituibile nei test.
var adesso = time.Now

func (s *scanner) securityTxt(ctx context.Context, asset string) Esito {
	r, err := s.richiedi(ctx, http.MethodGet, s.destinazione(percorsoSecurity, true), nil)
	if err != nil {
		return errore(keySecurityTxt, err)
	}
	return ValutaSecurityTxt(asset, r)
}

// ValutaSecurityTxt: assente e' info, scaduto e' low, valido nessun finding
// (e il finding aperto si risolve).
func ValutaSecurityTxt(asset string, r *Risposta) Esito {
	e := Esito{Controllo: keySecurityTxt, Status: r.Status, Stato: "ok"}
	t := r.testo()
	rif := "https://www.rfc-editor.org/rfc/rfc9116"
	if r.Status != http.StatusOK || html(r) || !contattoSec.MatchString(t) {
		e.Stato = "found"
		e.Finding = nuovoFinding(asset, keySecurityTxt, plugincontract.SeverityInfo,
			"security.txt assente",
			"Senza /.well-known/security.txt chi trova una vulnerabilita' non sa a chi segnalarla. Pubblicare il file con almeno Contact ed Expires (RFC 9116).",
			map[string]any{"status": r.Status, "present": false}, rif)
		return e
	}
	m := scadenzaSec.FindStringSubmatch(t)
	if m == nil {
		return e
	}
	scad, err := time.Parse(time.RFC3339, m[1])
	if err != nil || !scad.Before(adesso()) {
		return e
	}
	e.Stato = "found"
	e.Finding = nuovoFinding(asset, keySecurityTxt, plugincontract.SeverityLow,
		"security.txt scaduto",
		"Il campo Expires di security.txt e' nel passato: per RFC 9116 il file non va piu' considerato valido, e i contatti potrebbero non esserlo piu'. Aggiornarlo.",
		map[string]any{"status": r.Status, "present": true, "expires": tronca(m[1], 40)}, rif)
	return e
}
