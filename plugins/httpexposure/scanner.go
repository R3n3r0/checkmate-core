package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// Esito e' il risultato di un controllo.
type Esito struct {
	Controllo Controllo
	Risposta  *Risposta
	Errore    string
	// Esito: "exposed", "not-found", "inconclusive", "info", "error".
	Stato   string
	Finding *plugincontract.Finding
	Nota    string
}

// Esegui fa la baseline e poi i controlli. completo e' false se la baseline
// o anche un solo controllo non hanno avuto risposta.
func (s *scanner) Esegui(ctx context.Context, controlli []Controllo) (map[string]any, []map[string]any, []plugincontract.Finding, bool) {
	asset := Asset(s.base)
	res := map[string]any{"url": asset}
	righe := []map[string]any{}
	findings := []plugincontract.Finding{}

	b, err := s.baseline(ctx)
	if err != nil {
		res["error"] = fmt.Sprintf("%s non raggiungibile: %s", netguard.Oscura(asset), err)
		righe = append(righe, map[string]any{"path": "baseline", "status": 0, "outcome": "error", "severity": "", "detail": res["error"]})
		return res, righe, nil, false
	}
	res["baseline"] = map[string]any{"path": b.Percorso, "status": b.Get.Status, "length": len(b.Get.Corpo), "head_status": b.Head.Status}

	esiti := make([]Esito, len(controlli))
	lavoro := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < s.paralleli; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range lavoro {
				esiti[i] = s.controlla(ctx, asset, controlli[i], b)
				if s.pausa > 0 {
					t := time.NewTimer(s.pausa)
					select {
					case <-ctx.Done():
					case <-t.C:
					}
					t.Stop()
				}
			}
		}()
	}
	for i := range controlli {
		if ctx.Err() != nil {
			esiti[i] = Esito{Controllo: controlli[i], Stato: "error", Errore: "tempo scaduto prima del controllo"}
			continue
		}
		lavoro <- i
	}
	close(lavoro)
	wg.Wait()

	completo := true
	var errori []string
	esposti := 0
	controllati := []map[string]any{}
	for _, e := range esiti {
		status := 0
		if e.Risposta != nil {
			status = e.Risposta.Status
		}
		s.catturaRisposta(s.destinazione(e.Controllo), e.Risposta)
		riga := map[string]any{"path": e.Controllo.Percorso, "status": status, "outcome": e.Stato, "severity": "", "detail": e.Nota}
		voce := map[string]any{"path": e.Controllo.Percorso, "status": status, "outcome": e.Stato}
		switch {
		case e.Stato == "error":
			completo = false
			errori = append(errori, e.Controllo.Percorso+": "+e.Errore)
			riga["detail"] = e.Errore
		case e.Finding != nil:
			findings = append(findings, *e.Finding)
			riga["severity"] = string(e.Finding.Severity)
			riga["detail"] = e.Finding.Title
			if e.Stato == "exposed" {
				esposti++
			}
		}
		righe = append(righe, riga)
		controllati = append(controllati, voce)
	}
	res["checks"] = controllati
	res["exposed"] = esposti
	res["findings"] = len(findings)
	if len(errori) > 0 {
		res["errors"] = errori
		res["error"] = fmt.Sprintf("%d controlli senza risposta: i finding non vengono emessi", len(errori))
	}
	return res, righe, findings, completo
}

func (s *scanner) baseline(ctx context.Context) (*Baseline, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	p := "/checkmate-" + hex.EncodeToString(buf[:]) + "-inesistente"
	dest := (&url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: s.base.Path + p}).String()
	g, err := s.richiedi(ctx, http.MethodGet, dest)
	if err != nil {
		return nil, err
	}
	h, err := s.richiedi(ctx, http.MethodHead, dest)
	if err != nil {
		return nil, err
	}
	return &Baseline{Percorso: p, Get: g, Head: h}, nil
}

func (s *scanner) controlla(ctx context.Context, asset string, c Controllo, b *Baseline) Esito {
	e := Esito{Controllo: c}
	metodo := http.MethodGet
	if c.Head {
		metodo = http.MethodHead
	}
	r, err := s.richiedi(ctx, metodo, s.destinazione(c))
	if err != nil {
		e.Stato, e.Errore = "error", err.Error()
		return e
	}
	e.Risposta = r
	if r.Status == http.StatusTooManyRequests || r.Status == http.StatusServiceUnavailable {
		e.Stato, e.Errore = "error", fmt.Sprintf("risposta %d: il server limita le richieste, aumentare delay_ms", r.Status)
		return e
	}
	return Valuta(asset, c, r, b)
}
