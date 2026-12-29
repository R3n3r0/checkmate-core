package findingevents

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/runctx"
)

// ordineEventi è l'ordine dei tipi nella tabella e in events.
var ordineEventi = map[model.FindingEventType]int{
	model.FindingEventNew: 0, model.FindingEventReopened: 1, model.FindingEventChanged: 2, model.FindingEventResolved: 3,
}

// porte collega il tipo di evento alla sua porta.
var porte = map[model.FindingEventType]string{
	model.FindingEventNew: PortNew, model.FindingEventResolved: PortResolved,
	model.FindingEventReopened: PortReopened, model.FindingEventChanged: PortChanged,
}

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, soglia, max, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if e.Findings == nil {
		return plugincontract.Output{}, fmt.Errorf("storico dei finding non disponibile")
	}
	fase, ok := faseDi(ctx)
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("il nodo gira solo dentro un run di workflow: riporta cosa il run ha registrato nello storico")
	}
	trans, senzaErrori, registrata, err := fase.leggi()
	if !registrata {
		return plugincontract.Output{}, fmt.Errorf("i finding del run non sono stati registrati prima del nodo")
	}
	if err != nil {
		// Il messaggio del database resta nel log dell'host.
		return plugincontract.Output{}, fmt.Errorf("registrazione dei finding del run fallita")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}

	var tenute []findings.Transizione
	ora := time.Now()
	soppressi := 0
	for _, t := range trans {
		if !vale(t, cfg, soglia) {
			continue
		}
		if !cfg.IncludeSuppressed && t.Tipo != model.FindingEventResolved && findings.Soppresso(t.Finding, ora) {
			soppressi++
			continue
		}
		if t.Tipo == model.FindingEventChanged && cfg.IgnoreEvidence {
			t.Cambi = senzaEvidenze(t.Cambi)
			if len(t.Cambi) == 0 {
				continue
			}
		}
		tenute = append(tenute, t)
	}
	// Dal più grave; a parità, nuovi, riaperti, cambiati, risolti, poi per
	// asset e key: l'ordine non dipende da quello dello storico.
	sort.SliceStable(tenute, func(i, j int) bool {
		a, b := tenute[i], tenute[j]
		ra, rb := plugincontract.Severity(a.Finding.Severity).Rank(), plugincontract.Severity(b.Finding.Severity).Rank()
		if ra != rb {
			return ra > rb
		}
		if a.Tipo != b.Tipo {
			return ordineEventi[a.Tipo] < ordineEventi[b.Tipo]
		}
		if a.Finding.Asset != b.Finding.Asset {
			return a.Finding.Asset < b.Finding.Asset
		}
		return a.Finding.Key < b.Finding.Key
	})
	troncati := len(tenute) > max
	if troncati {
		tenute = tenute[:max]
	}

	hosts := make([]string, 0, len(tenute))
	for _, t := range tenute {
		hosts = append(hosts, t.Finding.Host)
	}
	metas, err := e.Findings.MetaFor(hosts)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("lettura dei metadati degli asset fallita")
	}
	// Un workflow di un team non riceve i metadati degli asset di altri team.
	perimetro := runctx.PerimetroDi(ctx)
	for h, m := range metas {
		if !perimetro.Vede(m.Team) {
			delete(metas, h)
		}
	}

	conteggi := map[string]int{PortNew: 0, PortResolved: 0, PortReopened: 0, PortChanged: 0}
	perOwner := map[string]int{}
	perPorta := map[string][]any{}
	tutti := make([]any, 0, len(tenute))
	righe := make([]map[string]any, 0, len(tenute))
	for _, t := range tenute {
		meta := metas[t.Finding.Host]
		v := Voce(t, meta)
		porta := porte[t.Tipo]
		conteggi[porta]++
		owner := meta.Owner
		if owner == "" {
			owner = findings.NoValue
		}
		perOwner[owner]++
		perPorta[porta] = append(perPorta[porta], v)
		tutti = append(tutti, v)
		righe = append(righe, map[string]any{
			"event": string(t.Tipo), "asset": t.Finding.Asset, "severity": t.Finding.Severity,
			"title": t.Finding.Title, "owner": meta.Owner, "kind": t.Finding.Kind, "fingerprint": t.Finding.Fingerprint,
		})
	}

	sommario := map[string]any{
		"total": len(tutti), "by_event": conteggi, "by_owner": perOwner,
		"run_id": fase.RunID, "truncated": troncati, "max_findings": max,
		"resolution": senzaErrori, "suppressed": soppressi,
	}
	if troncati {
		sommario["warning"] = fmt.Sprintf("più di %d eventi: emessi i %d più gravi. Restringi il filtro o alza max_findings", max, max)
	}
	if !senzaErrori {
		sommario["note"] = "alcuni esiti del run sono in errore: in questo run non si è risolto nulla"
	}
	// Le porte vuote non si emettono: un notify collegato a resolved non
	// parte in un run che non ha risolto nulla.
	dati := map[string]any{PortResult: sommario}
	for porta, lista := range perPorta {
		dati[porta] = lista
	}
	if len(tutti) > 0 {
		dati[PortEvents] = tutti
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// vale applica i filtri della config a una transizione.
func vale(t findings.Transizione, cfg Config, soglia plugincontract.Severity) bool {
	f := t.Finding
	if plugincontract.Severity(f.Severity).Rank() < soglia.Rank() {
		return false
	}
	if cfg.Kind != "" && f.Kind != cfg.Kind {
		return false
	}
	return cfg.Host == "" || f.Host == cfg.Host
}

func senzaEvidenze(cambi []string) []string {
	var out []string
	for _, c := range cambi {
		if c != findings.CambioEvidenze {
			out = append(out, c)
		}
	}
	return out
}
