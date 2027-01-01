package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// Esito e' il risultato di un controllo.
type Esito struct {
	// Controllo e' la Key del finding (o il nome del controllo).
	Controllo string
	Status    int
	// Stato: "found", "ok", "inconclusive", "error".
	Stato   string
	Finding *plugincontract.Finding
	Nota    string
}

// Esegui fa i controlli scelti, uno dopo l'altro. completo e' false se anche
// una sola richiesta non ha avuto risposta.
func (s *scanner) Esegui(ctx context.Context, scelti map[string]bool) (map[string]any, []map[string]any, []plugincontract.Finding, bool) {
	asset := Asset(s.base)
	res := map[string]any{"url": asset}
	righe := []map[string]any{}

	// La baseline e' un percorso che certamente non esiste: serve contro i
	// soft-404 del directory listing ed e' la pagina di errore da esaminare.
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		res["error"] = "generazione del percorso casuale fallita"
		return res, righe, nil, false
	}
	percorsoBase := "/checkmate-" + hex.EncodeToString(buf[:]) + "-inesistente/"
	b, err := s.richiedi(ctx, http.MethodGet, s.destinazione(percorsoBase, false), nil)
	if err != nil {
		res["error"] = fmt.Sprintf("%s non raggiungibile: %s", netguard.Oscura(asset), err)
		righe = append(righe, map[string]any{"check": "baseline", "status": 0, "outcome": "error", "severity": "", "detail": res["error"]})
		return res, righe, nil, false
	}
	res["baseline"] = map[string]any{"path": percorsoBase, "status": b.Status, "length": len(b.Corpo)}

	var esiti []Esito
	if scelti[gruppoCORS] {
		esiti = append(esiti, s.cors(ctx, asset)...)
	}
	if scelti[gruppoMetodi] {
		esiti = append(esiti, s.metodi(ctx, asset))
	}
	if scelti[gruppoTrace] {
		esiti = append(esiti, s.trace(ctx, asset))
	}
	if scelti[gruppoListing] {
		esiti = append(esiti, s.listing(ctx, asset, b)...)
	}
	if scelti[gruppoSecurity] {
		esiti = append(esiti, s.securityTxt(ctx, asset))
	}
	if scelti[gruppoErrori] {
		esiti = append(esiti, ValutaPaginaErrore(asset, b))
	}
	if scelti[gruppoHostHeader] {
		esiti = append(esiti, s.hostHeader(ctx, asset)...)
	}

	completo := true
	var errori []string
	findings := []plugincontract.Finding{}
	controllati := []map[string]any{}
	for _, e := range esiti {
		riga := map[string]any{"check": e.Controllo, "status": e.Status, "outcome": e.Stato, "severity": "", "detail": e.Nota}
		switch {
		case e.Stato == "error":
			completo = false
			errori = append(errori, e.Controllo+": "+e.Nota)
		case e.Finding != nil:
			findings = append(findings, *e.Finding)
			riga["severity"] = string(e.Finding.Severity)
			riga["detail"] = e.Finding.Title
		}
		righe = append(righe, riga)
		controllati = append(controllati, map[string]any{"check": e.Controllo, "status": e.Status, "outcome": e.Stato})
	}
	res["checks"] = controllati
	res["findings"] = len(findings)
	res["requests"] = s.richieste
	if len(errori) > 0 {
		res["errors"] = errori
		res["error"] = fmt.Sprintf("%d controlli senza risposta: i finding non vengono emessi", len(errori))
	}
	return res, righe, findings, completo
}

// errore e' l'esito di un controllo la cui richiesta non ha avuto risposta.
func errore(controllo string, err error) Esito {
	return Esito{Controllo: controllo, Stato: "error", Nota: err.Error()}
}

func nuovoFinding(asset, key string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif ...string) *plugincontract.Finding {
	f := plugincontract.Finding{
		Asset: asset, Kind: kindMisconfig, Key: key, Severity: sev,
		Title: titolo, Detail: dettaglio, Evidence: ev, References: rif,
	}
	if !f.Normalize() {
		return nil
	}
	return &f
}
