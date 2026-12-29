package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugins/consegna"
)

// corpoWebhookFinding e' il JSON del webhook per i finding. La forma e'
// stabile: counts ha sempre le cinque gravita', findings e' sempre una lista.
// Le evidenze non partono: possono essere grandi e contenere banner o header
// che non c'e' motivo di mandare fuori; chi le vuole usa siem-forward.
func corpoWebhookFinding(r rapporto) []byte {
	conteggi := map[string]int{}
	for _, g := range ordineGravita {
		conteggi[string(g)] = r.Conteggi[g]
	}
	voci := make([]map[string]any, 0, len(r.Voci))
	for _, v := range r.Voci {
		m := map[string]any{
			"fingerprint": v.Impronta,
			"asset":       v.Asset,
			"kind":        v.Kind,
			"key":         v.Key,
			"severity":    string(v.Severity),
			"title":       v.Title,
		}
		if v.Port > 0 {
			m["port"] = v.Port
		}
		if v.Protocol != "" {
			m["protocol"] = v.Protocol
		}
		if d := consegna.Tronca(consegna.PulisciMultiriga(v.Detail), maxDettaglioWeb); d != "" {
			m["detail"] = d
		}
		if len(v.References) > 0 {
			m["references"] = v.References
		}
		// Evento e metadati dell'host, solo se arrivano da monte
		// (finding-events, sla-breaches).
		if v.Evento != "" {
			m["event"] = v.Evento
		}
		if v.Owner != "" {
			m["owner"] = v.Owner
		}
		if len(v.Tags) > 0 {
			m["tags"] = v.Tags
		}
		if v.Criticality != "" {
			m["criticality"] = v.Criticality
		}
		voci = append(voci, m)
	}
	corpo := map[string]any{
		"source":          "checkmate",
		"summary":         r.Sommario,
		"min_severity":    string(r.Soglia),
		"total":           r.Totale,
		"resolved":        r.Risolti,
		"assets":          r.Asset,
		"counts":          conteggi,
		"below_threshold": r.Sotto,
		"omitted":         r.Omessi,
		"findings":        voci,
	}
	if r.Contesto != nil {
		corpo["alert"] = map[string]any{
			"title": r.Contesto.Titolo, "severity": r.Contesto.Severita,
			"summary": r.Contesto.Sommario, "fingerprint": r.Contesto.Impronta,
		}
	}
	b, _ := json.Marshal(corpo)
	return b
}
