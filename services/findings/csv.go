package findings

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
)

// csvHeader sono le colonne dell'export. host e poi owner, tags e
// criticality (i metadati dell'host, tag separati da spazi) sono in fondo
// perché sono arrivate dopo: chi legge le colonne per posizione continua a
// trovarle al loro posto. Per lo stesso motivo le colonne del triage
// (stato effettivo, motivo, scadenza, assegnatario, chi e quando l'ha
// cambiato) vengono dopo tutte le altre.
var csvHeader = []string{
	"id", "fingerprint", "workflow_id", "asset", "kind", "key", "severity", "title", "detail",
	"port", "protocol", "status", "first_seen", "last_seen", "resolved_at", "last_run_id",
	"references", "evidence", "host", "owner", "tags", "criticality",
	"triage_state", "triage_reason", "triage_expires_at", "assignee", "triage_updated_by", "triage_updated_at",
}

// CSVCell neutralizza la formula injection: Excel e LibreOffice eseguono come
// formula una cella che inizia con = + - @ (e, in alcune versioni, con tab o
// CR). Titoli, asset ed evidence arrivano dai plugin, cioè da banner e header
// scritti da chi è stato scansionato: un apice davanti li fa leggere come testo.
func CSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// WriteCSV scrive l'export dei finding che rispettano f, con l'intestazione e
// al massimo MaxExportRows righe.
func (s *Store) WriteCSV(w io.Writer, f Filter) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	tsp := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return ts(*t)
	}
	err := s.Each(f, MaxExportRows, func(d dto.FindingDTO) error {
		resolved := tsp(d.ResolvedAt)
		evidence := ""
		if len(d.Evidence) > 0 {
			b, _ := json.Marshal(d.Evidence)
			evidence = string(b)
		}
		row := []string{
			strconv.FormatUint(uint64(d.ID), 10), d.Fingerprint, strconv.FormatUint(uint64(d.WorkflowID), 10),
			d.Asset, d.Kind, d.Key, d.Severity, d.Title, d.Detail,
			strconv.Itoa(d.Port), d.Protocol, string(d.Status), ts(d.FirstSeen), ts(d.LastSeen), resolved,
			strconv.FormatUint(uint64(d.LastRunID), 10), strings.Join(d.References, " "), evidence, d.Host,
			d.Owner, strings.Join(d.Tags, " "), d.Criticality,
			string(d.TriageState), d.TriageReason, tsp(d.TriageExpiresAt), d.Assignee, d.TriageUpdatedBy, tsp(d.TriageUpdatedAt),
		}
		for i := range row {
			row[i] = CSVCell(row[i])
		}
		return cw.Write(row)
	})
	if err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}
