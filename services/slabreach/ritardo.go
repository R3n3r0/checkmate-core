package slabreach

import (
	"fmt"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

// maxTitolo lascia spazio al prefisso nei 500 caratteri della colonna.
const maxTitolo = 450

// Ritardo trasforma un finding in ritardo nel finding sla-breach: stesso
// asset, gravità e porta; la key è l'impronta del finding d'origine. Titolo,
// dettaglio ed evidenze non contengono nulla che cambi da un run all'altro
// (i giorni di ritardo stanno solo nella tabella), così il ritardo non
// risulta "cambiato" ogni giorno.
func Ritardo(d dto.FindingDTO, p findings.SLA) (plugincontract.Finding, bool) {
	if d.DueAt == nil || d.Kind == findings.KindSLA {
		return plugincontract.Finding{}, false
	}
	giorni := p.Giorni(d.Severity)
	f := plugincontract.Finding{
		Asset: d.Asset, Kind: findings.KindSLA, Key: d.Fingerprint,
		Severity: plugincontract.Severity(d.Severity),
		Title:    "SLA superato: " + troncato(d.Title, maxTitolo),
		Detail: fmt.Sprintf("Il finding %s (%s) è aperto dal %s: con la gravità %s andava corretto entro %d giorni, cioè entro il %s.",
			d.Kind, d.Key, d.FirstSeen.UTC().Format("2006-01-02"), d.Severity, giorni, d.DueAt.UTC().Format("2006-01-02")),
		Port: d.Port, Protocol: d.Protocol,
		Evidence: map[string]any{
			"fingerprint": d.Fingerprint, "finding_id": d.ID, "workflow_id": d.WorkflowID,
			"kind": d.Kind, "key": d.Key, "first_seen": d.FirstSeen.UTC().Format(time.RFC3339),
			"due_at": d.DueAt.UTC().Format(time.RFC3339), "sla_days": giorni,
			"members": []string{d.Fingerprint},
		},
	}
	if len(d.References) > 0 {
		f.References = append([]string(nil), d.References[:min(len(d.References), 5)]...)
	}
	return f, f.Normalize()
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
