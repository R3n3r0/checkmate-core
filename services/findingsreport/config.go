package findingsreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/report"
)

// Config è la config del nodo.
type Config struct {
	Title               string   `json:"title"`
	WorkflowIDs         []uint   `json:"workflow_ids"`
	Hosts               []string `json:"hosts"`
	Kind                string   `json:"kind"`
	MinSeverity         string   `json:"min_severity"`
	Tag                 string   `json:"tag"`
	Owner               string   `json:"owner"`
	Criticality         string   `json:"criticality"`
	Overdue             bool     `json:"overdue"`
	Triage              string   `json:"triage"`
	IncludeResolvedDays int      `json:"include_resolved_days"`
	CompareDays         int      `json:"compare_days"`
	MaxFindings         int      `json:"max_findings"`
	Attachment          string   `json:"attachment"`
	MaxAttachmentBytes  int      `json:"max_attachment_bytes"`
}

// impostazioni è la config validata, con i default applicati.
type impostazioni struct {
	titolo        string
	filtro        findings.Filter
	risoltiGiorni int
	confronto     int
	maxFinding    int
	formato       string
	maxByte       int
}

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti
// e i valori fuori scala (non li riduce: un errore si vede al salvataggio).
func parseConfig(raw json.RawMessage) (impostazioni, error) {
	var c Config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return impostazioni{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	imp := impostazioni{
		titolo:        report.NormalizeTitle(c.Title),
		filtro:        findings.Filter{Status: model.FindingOpen, Overdue: c.Overdue},
		risoltiGiorni: c.IncludeResolvedDays,
		confronto:     c.CompareDays,
		maxFinding:    c.MaxFindings,
		formato:       strings.ToLower(strings.TrimSpace(c.Attachment)),
		maxByte:       c.MaxAttachmentBytes,
	}
	f := &imp.filtro

	if len(c.WorkflowIDs) > MaxFiltri || len(c.Hosts) > MaxFiltri {
		return imp, fmt.Errorf("workflow_ids e hosts: al massimo %d valori", MaxFiltri)
	}
	visti := map[uint]bool{}
	for _, id := range c.WorkflowIDs {
		if id == 0 {
			return imp, fmt.Errorf("workflow_ids: 0 non è l'ID di un workflow")
		}
		if !visti[id] {
			visti[id] = true
			f.WorkflowIDs = append(f.WorkflowIDs, id)
		}
	}
	for _, h := range c.Hosts {
		h = strings.TrimSpace(h)
		switch {
		case h == "":
			return imp, fmt.Errorf("hosts: valore vuoto (per i finding senza host usa %s)", findings.NoHost)
		case len(h) > 255:
			return imp, fmt.Errorf("hosts: %q troppo lungo", troncato(h, 30))
		case h == findings.NoHost:
			// Come il filtro host= della lista: i finding senza host.
			h = ""
		}
		f.Hosts = append(f.Hosts, h)
	}
	f.Kind = strings.TrimSpace(c.Kind)
	if len(f.Kind) > 100 {
		return imp, fmt.Errorf("kind troppo lungo")
	}
	if s := strings.ToLower(strings.TrimSpace(c.MinSeverity)); s != "" {
		sev := plugincontract.Severity(s)
		if !sev.Valid() {
			return imp, fmt.Errorf("min_severity %q non valida (info, low, medium, high, critical)", troncato(c.MinSeverity, 30))
		}
		f.MinSeverity = sev
	}
	if s := strings.TrimSpace(c.Tag); s != "" {
		t, ok := findings.NormalizeTag(s)
		if !ok {
			return imp, fmt.Errorf("tag %q non valido (lettere, cifre e . _ : / -, al massimo %d caratteri)", troncato(s, 30), findings.MaxTagLength)
		}
		f.Tag = t
	}
	f.Owner = strings.TrimSpace(c.Owner)
	if len(f.Owner) > 255 {
		return imp, fmt.Errorf("owner troppo lungo")
	}
	switch cr := strings.ToLower(strings.TrimSpace(c.Criticality)); cr {
	case "":
	case findings.NoValue:
		f.Criticality = findings.NoValue
	default:
		if model.CriticalityRankOf(cr) <= 0 {
			return imp, fmt.Errorf("criticality %q non valida (low, medium, high, critical o -)", troncato(c.Criticality, 30))
		}
		f.Criticality = cr
	}

	// Il triage: per default il report tiene solo i finding attivi, come la
	// vista predefinita della console; all li tiene tutti.
	switch t := strings.ToLower(strings.TrimSpace(c.Triage)); t {
	case "":
		f.Triage = findings.TriageActive
	case TriageAll:
	case findings.TriageActive, findings.TriageSuppressed:
		f.Triage = t
	default:
		if !model.TriageState(t).Valid() {
			return imp, fmt.Errorf("triage %q non valido (active, all, suppressed o uno stato di triage)", troncato(c.Triage, 30))
		}
		f.Triage = t
	}

	if imp.risoltiGiorni < 0 || imp.risoltiGiorni > MaxResolvedDays {
		return imp, fmt.Errorf("include_resolved_days %d fuori scala (0-%d)", c.IncludeResolvedDays, MaxResolvedDays)
	}
	if imp.risoltiGiorni > 0 && c.Overdue {
		return imp, fmt.Errorf("include_resolved_days e overdue insieme: un finding risolto non è in ritardo")
	}
	switch {
	case imp.confronto == 0:
		imp.confronto = DefaultCompareDays
	case imp.confronto < 1 || imp.confronto > MaxCompareDays:
		return imp, fmt.Errorf("compare_days %d fuori scala (1-%d)", c.CompareDays, MaxCompareDays)
	}
	switch {
	case imp.maxFinding == 0:
		imp.maxFinding = DefaultMaxFindings
	case imp.maxFinding < 1 || imp.maxFinding > MaxFindings:
		return imp, fmt.Errorf("max_findings %d fuori scala (1-%d)", c.MaxFindings, MaxFindings)
	}
	switch imp.formato {
	case "":
		imp.formato = FormatPDF
	case FormatPDF, FormatHTML, FormatCSV, FormatNone:
	default:
		return imp, fmt.Errorf("attachment %q sconosciuto: usa pdf, html, csv o none", troncato(c.Attachment, 30))
	}
	switch {
	case imp.maxByte == 0:
		imp.maxByte = DefaultMaxAttachmentBytes
	case imp.maxByte < 1024 || imp.maxByte > MaxAttachmentBytes:
		return imp, fmt.Errorf("max_attachment_bytes %d fuori scala (1024-%d)", c.MaxAttachmentBytes, MaxAttachmentBytes)
	}
	return imp, nil
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
