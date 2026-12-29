package findings

import (
	"encoding/json"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// ToDTO converte la riga nel formato dell'API. Evidence, References e Tags
// sono sempre un oggetto e due liste, mai null. due_at e overdue dipendono
// dalla politica SLA: li aggiungono i metodi dello Store, come proprietario,
// tag e criticità dell'host, che non stanno nella riga (withMeta). Il triage
// è quello salvato: lo stato effettivo lo dà conScadenza.
func ToDTO(f *model.Finding) dto.FindingDTO {
	out := dto.FindingDTO{
		ID: f.ID, Fingerprint: f.Fingerprint, WorkflowID: f.WorkflowID,
		Asset: f.Asset, Host: f.Host, Kind: f.Kind, Key: f.Key, Severity: f.Severity,
		Title: f.Title, Detail: f.Detail, Port: f.Port, Protocol: f.Protocol,
		Evidence: map[string]any{}, References: []string{}, Tags: []string{},
		Status: f.Status, FirstSeen: f.FirstSeen, LastSeen: f.LastSeen,
		ResolvedAt: f.ResolvedAt, LastRunID: f.LastRunID,
		TriageState: f.TriageState, TriageReason: f.TriageReason, TriageExpiresAt: f.TriageExpiresAt,
		Assignee: f.Assignee, TriageUpdatedAt: f.TriageUpdatedAt, TriageUpdatedBy: f.TriageUpdatedBy,
	}
	if out.TriageState == "" {
		out.TriageState = model.TriageNone
	}
	// La scadenza è la fine di un giorno UTC (parseScadenza): MySQL la
	// rilegge nel fuso del server, e in JSON diventerebbe il giorno dopo.
	if f.TriageExpiresAt != nil {
		u := f.TriageExpiresAt.UTC()
		out.TriageExpiresAt = &u
	}
	if f.Evidence != "" {
		_ = json.Unmarshal([]byte(f.Evidence), &out.Evidence)
	}
	if f.References != "" {
		_ = json.Unmarshal([]byte(f.References), &out.References)
	}
	if out.Evidence == nil {
		out.Evidence = map[string]any{}
	}
	if out.References == nil {
		out.References = []string{}
	}
	return out
}

// EventDTO converte un evento nel formato dell'API.
func EventDTO(e *model.FindingEvent) dto.FindingEventDTO {
	return dto.FindingEventDTO{
		ID: e.ID, FindingID: e.FindingID, WorkflowID: e.WorkflowID, RunID: e.RunID,
		Type: e.Type, Severity: e.Severity, Asset: e.Asset, Title: e.Title, CreatedAt: e.CreatedAt,
	}
}
