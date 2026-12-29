package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// --- metodi ---------------------------------------------------------------

// metodi chiede OPTIONS e legge Allow (e Public, che IIS usa al suo posto).
// I metodi dichiarati non si provano: una PUT o una DELETE scriverebbero.
func (s *scanner) metodi(ctx context.Context, asset string) Esito {
	r, err := s.richiedi(ctx, http.MethodOptions, s.destinazione("", false), nil)
	if err != nil {
		return errore(keyMetodi, err)
	}
	return ValutaMetodi(asset, r)
}

// ValutaMetodi esamina la risposta a OPTIONS.
func ValutaMetodi(asset string, r *Risposta) Esito {
	e := Esito{Controllo: keyMetodi, Status: r.Status, Stato: "ok"}
	dichiarati := map[string]bool{}
	for _, h := range []string{"Allow", "Public"} {
		for _, v := range r.Header.Values(h) {
			for _, m := range strings.Split(v, ",") {
				m = strings.ToUpper(strings.TrimSpace(m))
				if m != "" && len(m) <= 20 {
					dichiarati[m] = true
				}
			}
		}
	}
	var pericolosi []string
	for m := range dichiarati {
		if metodiPericolosi[m] {
			pericolosi = append(pericolosi, m)
		}
	}
	if len(pericolosi) == 0 {
		return e
	}
	sort.Strings(pericolosi)
	e.Stato = "found"
	e.Finding = nuovoFinding(asset, keyMetodi, plugincontract.SeverityLow,
		"Metodi HTTP pericolosi dichiarati da OPTIONS",
		"La risposta a OPTIONS dichiara metodi che scrivono sul server (PUT, DELETE, WebDAV) o rispediscono la richiesta (TRACE). Il plugin non li prova: verificare a mano che richiedano autenticazione, e disattivare quelli che l'applicazione non usa.",
		map[string]any{"status": r.Status, "methods": pericolosi, "method": http.MethodOptions},
		riferimentoTrace)
	return e
}

// --- TRACE ----------------------------------------------------------------

// trace manda un TRACE con un header marcatore casuale: se torna nel corpo, il
// server rispedisce le richieste, header compresi.
func (s *scanner) trace(ctx context.Context, asset string) Esito {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return errore(keyTrace, err)
	}
	marcatore := "checkmate-" + hex.EncodeToString(buf[:])
	r, err := s.richiedi(ctx, http.MethodTrace, s.destinazione("", false), map[string]string{headerMarcatore: marcatore})
	if err != nil {
		return errore(keyTrace, err)
	}
	return ValutaTrace(asset, r, marcatore)
}

// ValutaTrace esamina la risposta al TRACE.
func ValutaTrace(asset string, r *Risposta, marcatore string) Esito {
	e := Esito{Controllo: keyTrace, Status: r.Status, Stato: "ok"}
	if r.Status != http.StatusOK || !strings.Contains(r.testo(), marcatore) {
		return e
	}
	e.Stato = "found"
	e.Finding = nuovoFinding(asset, keyTrace, plugincontract.SeverityMedium,
		"Metodo TRACE attivo",
		"Il server risponde a TRACE rispedendo la richiesta ricevuta, header compresi: in combinazione con altre debolezze permette di leggere cookie HttpOnly o header aggiunti da un proxy (Cross-Site Tracing). Disattivare TRACE (TraceEnable off in Apache).",
		map[string]any{"status": r.Status, "content_type": tipoMedia(r), "echoed": true, "method": http.MethodTrace},
		riferimentoTrace)
	return e
}
