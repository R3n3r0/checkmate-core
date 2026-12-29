package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// --- esecuzione ---

func (osvlookup) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	pacchetti, saltati, err := Raccogli(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	client, err := nuovoClient()
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutMassimo
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var avvisi []string
	if len(pacchetti) > cfg.MaxPacchetti {
		avvisi = append(avvisi, fmt.Sprintf("%d pacchetti oltre il limite di %d non interrogati", len(pacchetti)-cfg.MaxPacchetti, cfg.MaxPacchetti))
		pacchetti = pacchetti[:cfg.MaxPacchetti]
	}

	// 1. querybatch: per ogni pacchetto gli identificativi.
	type colpo struct {
		p  Pacchetto
		id string
	}
	var colpi []colpo
	for da := 0; da < len(pacchetti); da += perBatch {
		a := min(da+perBatch, len(pacchetti))
		r, err := client.batch(ctx, pacchetti[da:a])
		if err != nil {
			return plugincontract.Output{}, fmt.Errorf("querybatch su OSV fallita: %w", err)
		}
		for i, res := range r.Results {
			p := pacchetti[da+i]
			if res.NextPageToken != "" {
				avvisi = append(avvisi, p.Nome+": OSV ha altre vulnerabilita' oltre la prima pagina, non lette")
			}
			for _, v := range res.Vulns {
				if idValido.MatchString(v.ID) {
					colpi = append(colpi, colpo{p, v.ID})
				}
			}
		}
	}

	// 2. dettagli, entro il tetto e con poche richieste in parallelo.
	var ids []string
	visti := map[string]bool{}
	for _, c := range colpi {
		if !visti[c.id] {
			visti[c.id] = true
			ids = append(ids, c.id)
		}
	}
	if len(ids) > cfg.MaxDettagli {
		avvisi = append(avvisi, fmt.Sprintf("dettagli letti per %d vulnerabilita' su %d: le altre hanno gravita' medium", cfg.MaxDettagli, len(ids)))
		ids = ids[:cfg.MaxDettagli]
	}
	dettagli := map[string]*Vuln{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concorrenza)
	errori := 0
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			v, err := client.vuln(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errori++
				if errori <= 5 {
					avvisi = append(avvisi, fmt.Sprintf("%s: dettagli non letti: %v", id, err))
				}
				return
			}
			dettagli[id] = v
		}()
	}
	wg.Wait()
	if errori > 5 {
		avvisi = append(avvisi, fmt.Sprintf("altri %d dettagli non letti", errori-5))
	}

	// 3. finding.
	fs := make([]plugincontract.Finding, 0, len(colpi))
	righe := make([]map[string]any, 0, len(colpi))
	for _, c := range colpi {
		f, riga := finding(c.p, c.id, dettagli[c.id])
		if f.Normalize() {
			fs = append(fs, f)
			righe = append(righe, riga)
		}
	}
	ordine := make([]int, len(fs))
	for i := range ordine {
		ordine[i] = i
	}
	sort.SliceStable(ordine, func(a, b int) bool {
		return fs[ordine[a]].Severity.Rank() > fs[ordine[b]].Severity.Rank()
	})
	fs2 := make([]plugincontract.Finding, len(fs))
	righe2 := make([]map[string]any, len(righe))
	for i, j := range ordine {
		fs2[i], righe2[i] = fs[j], righe[j]
	}

	sommario := map[string]any{
		"queried": len(pacchetti), "skipped": saltati, "warnings": avvisi,
		"vulns": len(fs2), "details": len(dettagli),
	}
	render, _ := json.Marshal(map[string]any{"rows": righe2})
	return plugincontract.Output{
		Data: map[string]any{
			"vulns":                     righe2,
			"summary":                   sommario,
			plugincontract.FindingsPort: plugincontract.FindingsData(fs2),
		},
		Render: render,
	}, nil
}
