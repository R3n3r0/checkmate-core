package assetmetasync

import (
	"sort"
	"strings"

	"go-va-continous-scanner/services/findings"
)

// descrivi prepara l'uscita changes e la tabella: gli host modificati (o
// che lo sarebbero) e le righe scartate, nell'ordine delle righe.
func descrivi(imp impostazioni, cambi []*cambio, scarti []scarto) ([]any, []map[string]any) {
	type voce struct {
		riga int
		v    map[string]any
	}
	var tutte []voce
	for _, c := range cambi {
		if c.invariato {
			continue
		}
		azione := "updated"
		if c.creato {
			azione = "created"
		}
		if imp.prova {
			azione = "would_" + strings.TrimSuffix(azione, "d")
		}
		v := map[string]any{
			"row": c.riga, "host": c.dopo.Host, "action": azione,
			"owner": c.dopo.Owner, "tags": findings.SplitTags(c.dopo.Tags), "criticality": c.dopo.Criticality,
		}
		if c.prima != nil {
			v["previous"] = map[string]any{
				"owner": c.prima.Owner, "tags": findings.SplitTags(c.prima.Tags), "criticality": c.prima.Criticality,
			}
		}
		tutte = append(tutte, voce{c.riga, v})
	}
	for _, s := range scarti {
		tutte = append(tutte, voce{s.riga, map[string]any{"row": s.riga, "host": s.host, "action": "rejected", "reason": s.motivo}})
	}
	sort.SliceStable(tutte, func(i, j int) bool { return tutte[i].riga < tutte[j].riga })
	voci := make([]any, 0, len(tutte))
	tabella := make([]map[string]any, 0, min(len(tutte), 500))
	for i, t := range tutte {
		voci = append(voci, t.v)
		if i < 500 {
			r := map[string]any{"host": t.v["host"], "action": t.v["action"], "reason": t.v["reason"]}
			if tags, ok := t.v["tags"].([]string); ok {
				r["tags"] = strings.Join(tags, ", ")
			}
			r["owner"], r["criticality"] = t.v["owner"], t.v["criticality"]
			tabella = append(tabella, r)
		}
	}
	return voci, tabella
}
