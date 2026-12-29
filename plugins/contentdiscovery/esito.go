package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// EsitoScansione e' tutto cio' che esce da Esegui.
type EsitoScansione struct {
	Risultato map[string]any
	Righe     []map[string]any
	Trovati   []map[string]any
	URL       []string
	Finding   []plugincontract.Finding
	// Completo: ogni voce ha avuto una risposta valutabile, nessun blocco,
	// nessun tetto raggiunto. Solo allora si emettono i finding.
	Completo bool
}

// Esegui scansiona la base e, con recursion_depth, le directory trovate.
func (s *scanner) Esegui(ctx context.Context) EsitoScansione {
	inizio := time.Now()
	padre := ctx
	ctx, s.ferma = context.WithCancel(ctx)
	defer s.ferma()
	t := time.NewTicker(time.Second / time.Duration(s.rate))
	defer t.Stop()
	s.tick = t.C

	asset := Asset(s.base)
	coda := []directory{{path: s.base.Path + "/"}}
	viste := map[string]bool{coda[0].path: true}
	var trovati []Trovato
	var avvisi []string
	falliti := 0
	directoryFatte := 0
	for len(coda) > 0 && ctx.Err() == nil {
		d := coda[0]
		coda = coda[1:]
		nuovi, f, err := s.directory(ctx, d)
		directoryFatte++
		falliti += f
		if err != nil {
			if d.profondita == 0 {
				return s.esitoIrraggiungibile(asset, err, inizio)
			}
			avvisi = append(avvisi, fmt.Sprintf("%s: %s", d.path, err))
			falliti++
			continue
		}
		trovati = append(trovati, nuovi...)
		if d.profondita >= s.ricorsione {
			continue
		}
		for _, n := range nuovi {
			if !strings.HasSuffix(n.Path, "/") || n.Esito == "redirect" || viste[n.Path] {
				continue
			}
			if len(viste) >= maxDirectory {
				avvisi = append(avvisi, fmt.Sprintf("oltre %d directory: %s e le successive non esplorate", maxDirectory, n.Path))
				break
			}
			viste[n.Path] = true
			coda = append(coda, directory{path: n.Path, profondita: d.profondita + 1})
		}
	}

	motivo := s.motivoStop()
	if motivo == "" && padre.Err() != nil {
		motivo = "tempo scaduto"
	}
	completo := motivo == "" && falliti == 0
	sort.Slice(trovati, func(i, j int) bool { return trovati[i].Path < trovati[j].Path })

	es := EsitoScansione{Righe: []map[string]any{}, Trovati: []map[string]any{}, URL: []string{}, Finding: []plugincontract.Finding{}, Completo: completo}
	for _, t := range trovati {
		chiave := strings.TrimPrefix(t.Path, s.base.Path)
		riga := map[string]any{"path": chiave, "status": t.Status, "length": t.Lunghezza, "category": t.Categoria, "outcome": t.Esito, "known": t.Noto}
		es.Righe = append(es.Righe, riga)
		voce := map[string]any{"url": t.URL, "path": chiave, "status": t.Status, "length": t.Lunghezza, "category": t.Categoria, "outcome": t.Esito, "known": t.Noto}
		if t.Tipo != "" {
			voce["content_type"] = t.Tipo
		}
		if t.Location != "" {
			voce["location"] = t.Location
		}
		es.Trovati = append(es.Trovati, voce)
		if t.Noto {
			continue
		}
		es.URL = append(es.URL, t.URL)
		if t.Categoria == "public" {
			// robots.txt, sitemap.xml: pubblici per definizione.
			continue
		}
		if f, ok := t.finding(asset, chiave); ok {
			es.Finding = append(es.Finding, f)
		}
	}
	res := map[string]any{
		"url": asset, "requests": s.richieste.Load(), "baseline_requests": s.baseline.Load(),
		"directories": directoryFatte, "found": len(trovati), "findings": len(es.Finding),
		"known": len(s.noti), "words": len(s.voci), "duration_ms": time.Since(inizio).Milliseconds(),
	}
	if b := s.blocchi.Load(); b > 0 {
		res["blocked_responses"] = b
	}
	if len(s.bloccati) > 0 {
		slices.Sort(s.bloccati)
		res["waf_blocked"] = len(s.bloccati)
		res["waf_blocked_paths"] = s.bloccati[:min(len(s.bloccati), maxBloccatiElencati)]
	}
	if len(s.estBloccate) > 0 {
		slices.Sort(s.estBloccate)
		res["waf_blocked_extensions"] = s.estBloccate
	}
	if e := s.errori.Load(); e > 0 {
		res["errors"] = e
	}
	if len(avvisi) > 0 {
		res["warnings"] = avvisi
	}
	switch {
	case motivo == "bloccato":
		res["blocked"] = true
		res["warning"] = fmt.Sprintf("il sito o il suo WAF ha bloccato %d richieste di fila: scansione fermata e finding non emessi. Abbassa rate_limit o aggiungi l'IP dello scanner alle eccezioni del WAF", maxBlocchiConsecutivi)
	case motivo == errTetto.Error():
		res["truncated"] = true
		res["warning"] = fmt.Sprintf("raggiunte %d richieste (max_requests): scansione incompleta e finding non emessi. Alza max_requests o riduci estensioni e ricorsione", s.massimo)
	case motivo != "":
		res["warning"] = motivo + ": scansione incompleta e finding non emessi"
	case !completo:
		res["warning"] = fmt.Sprintf("%d richieste senza risposta valutabile: finding non emessi", falliti)
	}
	es.Risultato = res
	return es
}

func (s *scanner) esitoIrraggiungibile(asset string, err error, inizio time.Time) EsitoScansione {
	msg := fmt.Sprintf("%s non raggiungibile: %s", netguard.Oscura(asset), err)
	if errors.Is(err, errBlocco) || s.motivoStop() == "bloccato" {
		msg = fmt.Sprintf("%s risponde con una pagina di blocco (WAF o limite di frequenza) già alla calibrazione: nessuna ricerca possibile", netguard.Oscura(asset))
	}
	return EsitoScansione{
		Risultato: map[string]any{"url": asset, "error": msg, "requests": s.richieste.Load(), "duration_ms": time.Since(inizio).Milliseconds()},
		Righe:     []map[string]any{{"path": "baseline", "status": 0, "length": 0, "category": "", "outcome": "error", "known": false}},
		Trovati:   []map[string]any{}, URL: []string{},
	}
}
