package report

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func toItem(d dto.FindingDTO) Item {
	it := Item{
		ID:            d.ID,
		Asset:         oneLine(d.Asset),
		Severity:      d.Severity,
		SeverityLabel: SeverityLabel(d.Severity),
		Status:        statusLabel(d.Status),
		Title:         oneLine(d.Title),
		Kind:          oneLine(d.Kind),
		Key:           oneLine(d.Key),
		Port:          "—",
		FirstSeen:     formatTime(d.FirstSeen),
		LastSeen:      formatTime(d.LastSeen),
		Detail:        strings.TrimSpace(clean(d.Detail)),
	}
	if d.Port > 0 {
		it.Port = fmt.Sprintf("%d", d.Port)
		if p := oneLine(d.Protocol); p != "" {
			it.Port += "/" + p
		}
	}
	for _, r := range d.References {
		if r = oneLine(r); r != "" {
			it.References = append(it.References, r)
		}
	}
	it.Evidence, it.EvidenceTruncated = evidenceText(d.Evidence)
	it.Triage = triageText(d)
	return it
}

// triageLabel sono i nomi degli stati di triage come li legge il
// destinatario.
var triageLabel = map[model.TriageState]string{
	model.TriageNone:          "Da valutare",
	model.TriageAcknowledged:  "Preso in carico",
	model.TriageAcceptedRisk:  "Rischio accettato",
	model.TriageFalsePositive: "Falso positivo",
	model.TriageFixedPending:  "Corretto, in attesa di verifica",
}

// TriageLabel ritorna il nome italiano di uno stato di triage.
func TriageLabel(t model.TriageState) string {
	if l, ok := triageLabel[t]; ok {
		return l
	}
	return oneLine(string(t))
}

// triageText riassume il triage di un finding su una riga; vuota se non
// c'è né uno stato né un assegnatario.
func triageText(d dto.FindingDTO) string {
	var parti []string
	if d.TriageState != "" && d.TriageState != model.TriageNone {
		s := TriageLabel(d.TriageState)
		if d.TriageExpiresAt != nil {
			s += " fino al " + d.TriageExpiresAt.UTC().Format("2006-01-02")
		}
		parti = append(parti, s)
		if r := oneLine(d.TriageReason); r != "" {
			parti = append(parti, "motivo: "+r)
		}
	}
	if a := oneLine(d.Assignee); a != "" {
		parti = append(parti, "assegnato a "+a)
	}
	return strings.Join(parti, " · ")
}
