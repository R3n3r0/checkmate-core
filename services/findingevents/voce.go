package findingevents

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

// Voce è un evento nella forma dei finding (plugincontract.FindingsData)
// più i campi dell'evento e i metadati dell'host:
//
//   - event: new, resolved, reopened o changed;
//   - fingerprint, finding_id, workflow_id, first_seen, last_seen (e
//     resolved_at per resolved);
//   - previous_severity e changes per changed;
//   - owner, tags, criticality dell'host (vuoti se non ne ha).
//
// Asset, kind e key sono quelli salvati: l'impronta che un nodo a valle
// ricalcola è quella dello storico, la stessa del finding emesso dallo
// scanner (è la dedup_key di PagerDuty in notify).
func Voce(t findings.Transizione, meta model.AssetMeta) map[string]any {
	r := t.Finding
	f := plugincontract.Finding{
		Asset: r.Asset, Kind: r.Kind, Key: r.Key, Severity: plugincontract.Severity(r.Severity),
		Title: r.Title, Detail: r.Detail, Port: r.Port, Protocol: r.Protocol,
	}
	if r.Evidence != "" {
		_ = json.Unmarshal([]byte(r.Evidence), &f.Evidence)
	}
	if r.References != "" {
		_ = json.Unmarshal([]byte(r.References), &f.References)
	}
	m := plugincontract.FindingsData([]plugincontract.Finding{f})[0].(map[string]any)
	m["event"] = string(t.Tipo)
	m["fingerprint"] = r.Fingerprint
	m["finding_id"] = r.ID
	m["workflow_id"] = r.WorkflowID
	m["first_seen"] = r.FirstSeen.UTC().Format(time.RFC3339)
	m["last_seen"] = r.LastSeen.UTC().Format(time.RFC3339)
	if r.TriageState != "" {
		m["triage_state"] = string(r.TriageState)
	}
	if t.Tipo == model.FindingEventResolved && r.ResolvedAt != nil {
		m["resolved_at"] = r.ResolvedAt.UTC().Format(time.RFC3339)
	}
	if t.Tipo == model.FindingEventChanged {
		m["previous_severity"] = t.GravitaPrecedente
		cambi := make([]any, len(t.Cambi))
		for i, c := range t.Cambi {
			cambi[i] = c
		}
		m["changes"] = cambi
	}
	findings.CampiAsset(m, meta.Owner, findings.SplitTags(meta.Tags), meta.Criticality)
	return m
}
