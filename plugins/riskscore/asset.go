package main

import (
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// PerAsset aggrega le voci (già ordinate) per host.
func PerAsset(p parametri, voci []Voce) []Asset {
	indice := map[string]int{}
	var out []Asset
	for _, v := range voci {
		i, ok := indice[v.Host]
		if !ok {
			i = len(out)
			indice[v.Host] = i
			c, r := criticitaDi(p, v.Host)
			out = append(out, Asset{Host: v.Host, Criticita: c, Regola: r})
		}
		out[i].Voci = append(out[i].Voci, v)
	}
	for i := range out {
		a := &out[i]
		somma := 0.0
		for _, v := range a.Voci[1:] {
			somma += v.Punteggio
		}
		a.Punteggio = findingkit.Arrotonda(a.Voci[0].Punteggio + quotaAltri*somma)
		a.Gravita = livello(p, a.Punteggio)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Punteggio != out[j].Punteggio {
			return out[i].Punteggio > out[j].Punteggio
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func livello(p parametri, punti float64) plugincontract.Severity {
	for _, g := range []plugincontract.Severity{
		plugincontract.SeverityCritical, plugincontract.SeverityHigh,
		plugincontract.SeverityMedium, plugincontract.SeverityLow,
	} {
		if punti >= p.soglie[g] {
			return g
		}
	}
	return plugincontract.SeverityInfo
}

func findingAsset(p parametri, a Asset) plugincontract.Finding {
	top := []any{}
	for i, v := range a.Voci {
		if i >= maxTopAsset {
			break
		}
		top = append(top, map[string]any{
			"fingerprint": v.Finding.Fingerprint(), "kind": v.Finding.Kind, "key": v.Finding.Key,
			"severity": string(v.Finding.Severity), "score": v.Punteggio,
		})
	}
	ev := map[string]any{
		"score": a.Punteggio, "findings": len(a.Voci), "top": top, "criticality": a.Criticita,
		"thresholds": map[string]any{
			"low": p.soglie["low"], "medium": p.soglie["medium"], "high": p.soglie["high"], "critical": p.soglie["critical"],
		},
	}
	if a.Regola != "" {
		ev["criticality_rule"] = a.Regola
	}
	primo := a.Voci[0]
	return plugincontract.Finding{
		Asset: a.Host, Kind: findingkit.KindRisk, Key: "asset-score", Severity: a.Gravita,
		// Il punteggio sta nel dettaglio e nelle evidenze, non nel titolo:
		// l'host segnala "cambiato" quando cambiano gravità o titolo, e un
		// punteggio che oscilla di un decimale non deve generare un evento.
		Title: fmt.Sprintf("Rischio %s per %s", a.Gravita, a.Host),
		Detail: fmt.Sprintf("Punteggio %s su %d finding. Il più rilevante: %s %s (%s), %s.",
			num(a.Punteggio), len(a.Voci), primo.Finding.Kind, primo.Finding.Key, primo.Finding.Title, primo.Spiegazione),
		Evidence: ev,
	}
}
