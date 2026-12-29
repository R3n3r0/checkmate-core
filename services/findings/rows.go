package findings

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// Tetti alle dimensioni dei campi: le colonne varchar hanno una lunghezza
// massima, e detail ed evidence non devono diventare un deposito di megabyte.
const (
	maxAsset    = 255
	maxKind     = 100
	maxKey      = 255
	maxTitle    = 500
	maxProtocol = 20
	maxDetail   = 64 << 10
	maxEvidence = 64 << 10
	maxRefs     = 64 << 10
)

// DeleteWorkflow rimuove finding, eventi, storia del triage e commenti di un
// workflow, dentro la transazione di chi cancella il workflow.
func DeleteWorkflow(tx *gorm.DB, workflowID uint) error {
	for _, m := range []any{&model.FindingEvent{}, &model.FindingTriageEvent{}, &model.FindingComment{}} {
		if err := tx.Where("workflow_id = ?", workflowID).Delete(m).Error; err != nil {
			return err
		}
	}
	return tx.Where("workflow_id = ?", workflowID).Delete(&model.Finding{}).Error
}

// toRow converte un finding normalizzato nella riga da salvare. Il
// fingerprint si calcola sui valori originali, prima di troncarli.
func toRow(f plugincontract.Finding, workflowID, runID uint, now time.Time) model.Finding {
	row := model.Finding{
		Fingerprint:  f.Fingerprint(),
		WorkflowID:   workflowID,
		Asset:        truncate(f.Asset, maxAsset),
		Host:         truncate(HostOf(f.Asset), maxAsset),
		Kind:         truncate(f.Kind, maxKind),
		Key:          truncate(f.Key, maxKey),
		Severity:     string(f.Severity),
		SeverityRank: f.Severity.Rank(),
		Title:        truncate(f.Title, maxTitle),
		Detail:       truncateBytes(f.Detail, maxDetail),
		Port:         f.Port,
		Protocol:     truncate(f.Protocol, maxProtocol),
		Status:       model.FindingOpen,
		FirstSeen:    now,
		LastSeen:     now,
		LastRunID:    runID,
		TriageState:  model.TriageNone,
	}
	if len(f.Evidence) > 0 {
		if b, err := json.Marshal(f.Evidence); err == nil && len(b) <= maxEvidence {
			row.Evidence = string(b)
		} else {
			row.Evidence = `{"truncated":true}`
		}
	}
	if len(f.References) > 0 {
		if b, err := json.Marshal(f.References); err == nil && len(b) <= maxRefs {
			row.References = string(b)
		}
	}
	return row
}

// truncate taglia s a n caratteri (non byte: le colonne varchar di MySQL e
// Postgres contano caratteri).
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// truncateBytes taglia s a n byte senza spezzare un carattere.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
