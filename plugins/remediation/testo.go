package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
)

func mappaAzione(a *Azione, conAsset bool) map[string]any {
	fs := make([]any, 0, min(len(a.Finding), maxFindingAz))
	for i, f := range a.Finding {
		if i >= maxFindingAz {
			break
		}
		fs = append(fs, map[string]any{
			"fingerprint": f.Fingerprint(), "asset": f.Asset, "kind": f.Kind, "key": f.Key,
			"severity": string(f.Severity), "title": f.Title,
		})
	}
	m := map[string]any{
		"id": a.Voce.ID, "title": a.Voce.Title, "effort": a.Voce.Effort, "impact": string(a.Impatto),
		"group": a.Gruppo, "steps": a.Voce.Steps, "references": a.Voce.References,
		"findings": fs, "finding_count": len(a.Finding),
	}
	if conAsset {
		m["asset"] = a.Asset
	}
	return m
}

var nomiGruppi = map[string]string{
	gruppoQuickWin: "Quick win (sforzo basso, impatto almeno medio)",
	gruppoMajor:    "Interventi importanti (impatto alto)",
	gruppoPlanned:  "Da pianificare",
	gruppoFillIn:   "Quando c'è tempo (sforzo e impatto bassi)",
}

var nomiSforzo = map[string]string{"low": "basso", "medium": "medio", "high": "alto"}

func testo(pi Piano, conteggi map[string]int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Piano di rimedio: %d azioni (%d quick win, %d importanti, %d da pianificare, %d minori).\n",
		len(pi.Azioni), conteggi[gruppoQuickWin], conteggi[gruppoMajor], conteggi[gruppoPlanned], conteggi[gruppoFillIn])
	corrente := ""
	for _, a := range pi.Azioni {
		if a.Gruppo != corrente {
			corrente = a.Gruppo
			fmt.Fprintf(&b, "\n## %s\n", nomiGruppi[corrente])
		}
		fmt.Fprintf(&b, "\n- [%s] %s su %s (sforzo %s, %d finding)\n", a.Impatto, a.Voce.Title, a.Asset, nomiSforzo[a.Voce.Effort], len(a.Finding))
		for i, s := range a.Voce.Steps {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, s)
		}
	}
	if len(pi.SenzaVoce) > 0 {
		fmt.Fprintf(&b, "\n## Senza voce nella base di conoscenza\n\n")
		for _, f := range pi.SenzaVoce {
			fmt.Fprintf(&b, "- [%s] %s %s su %s: %s\n", f.Severity, f.Kind, f.Key, f.Asset, findingkit.Tronca(f.Title, 200))
		}
	}
	return b.String()
}
