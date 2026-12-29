package report

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

func describeFilter(data *findings.ReportData) []KV {
	f := data.Filter
	status := "aperti"
	switch f.Status {
	case model.FindingResolved:
		status = "risolti"
	case "":
		status = "tutti"
	}
	if f.Status == model.FindingOpen && f.RisoltiDal != nil {
		status = "aperti e risolti dal " + f.RisoltiDal.UTC().Format("2006-01-02")
	}
	out := []KV{{"Stato", status}}
	if len(f.WorkflowIDs) > 0 {
		ids := make([]string, 0, len(f.WorkflowIDs))
		for _, id := range f.WorkflowIDs {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		out = append(out, KV{"Workflow", strings.Join(ids, ", ")})
	}
	if len(f.Hosts) > 0 {
		hs := make([]string, 0, len(f.Hosts))
		for _, h := range f.Hosts {
			hs = append(hs, hostLabel(h))
		}
		out = append(out, KV{"Host", strings.Join(hs, ", ")})
	}
	if f.MinSeverity != "" {
		out = append(out, KV{"Gravità minima", SeverityLabel(string(f.MinSeverity))})
	}
	if f.Asset != "" {
		out = append(out, KV{"Asset", oneLine(f.Asset)})
	}
	switch f.Host {
	case "":
	case findings.NoHost:
		out = append(out, KV{"Host", NoHostLabel + " (finding senza host)"})
	default:
		out = append(out, KV{"Host", oneLine(f.Host)})
	}
	if f.Kind != "" {
		out = append(out, KV{"Tipo", oneLine(f.Kind)})
	}
	if f.WorkflowID != 0 {
		wf := fmt.Sprintf("#%d", f.WorkflowID)
		if data.WorkflowName != "" {
			wf += " " + oneLine(data.WorkflowName)
		}
		out = append(out, KV{"Workflow", wf})
	}
	if f.Search != "" {
		out = append(out, KV{"Ricerca", oneLine(f.Search)})
	}
	if f.Tag != "" {
		out = append(out, KV{"Tag", oneLine(f.Tag)})
	}
	switch f.Owner {
	case "":
	case findings.NoValue:
		out = append(out, KV{"Proprietario", "nessuno"})
	default:
		out = append(out, KV{"Proprietario", oneLine(f.Owner)})
	}
	switch f.Criticality {
	case "":
	case findings.NoValue:
		out = append(out, KV{"Criticità", "non assegnata"})
	default:
		out = append(out, KV{"Criticità minima", CriticalityLabel(f.Criticality)})
	}
	switch f.Triage {
	case "":
	case findings.TriageActive:
		out = append(out, KV{"Triage", "attivi (esclusi rischi accettati e falsi positivi)"})
	case findings.TriageSuppressed:
		out = append(out, KV{"Triage", "rischi accettati e falsi positivi"})
	default:
		out = append(out, KV{"Triage", TriageLabel(model.TriageState(f.Triage))})
	}
	switch f.Assignee {
	case "":
	case findings.NoValue:
		out = append(out, KV{"Assegnatario", "nessuno"})
	default:
		out = append(out, KV{"Assegnatario", oneLine(f.Assignee)})
	}
	if f.ExpiresWithin > 0 {
		out = append(out, KV{"Rischi accettati in scadenza", fmt.Sprintf("entro %d giorni", f.ExpiresWithin)})
	}
	return out
}
