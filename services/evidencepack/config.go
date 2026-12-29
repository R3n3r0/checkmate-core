package evidencepack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/services/findings"
)

// Config è la config del nodo.
type Config struct {
	Framework          string `json:"framework"`
	PeriodDays         int    `json:"period_days"`
	Title              string `json:"title"`
	WorkflowIDs        []uint `json:"workflow_ids"`
	Tag                string `json:"tag"`
	MaxFindings        int    `json:"max_findings"`
	EvidenceBytes      *int   `json:"evidence_bytes"`
	MaxAttachmentBytes int    `json:"max_attachment_bytes"`
}

// impostazioni è la config validata, con i default applicati.
type impostazioni struct {
	framework  string
	giorni     int
	titolo     string
	workflow   []uint
	tag        string
	maxFinding int
	evidenza   int
	maxByte    int
}

const maxTitolo = 150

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
		framework:  strings.ToLower(strings.TrimSpace(c.Framework)),
		giorni:     c.PeriodDays,
		maxFinding: c.MaxFindings,
		evidenza:   MaxEvidenceBytes,
		maxByte:    c.MaxAttachmentBytes,
	}
	cat, err := catalogo()
	if err != nil {
		return imp, err
	}
	switch {
	case imp.framework == "":
		return imp, fmt.Errorf("framework obbligatorio: iso27001, nis2, dora o pci")
	case cat.Frameworks[imp.framework].Name == "":
		return imp, fmt.Errorf("framework %q sconosciuto: usa iso27001, nis2, dora o pci", troncato(c.Framework, 30))
	}
	switch {
	case imp.giorni == 0:
		imp.giorni = DefaultPeriodDays
	case imp.giorni < 1 || imp.giorni > MaxPeriodDays:
		return imp, fmt.Errorf("period_days %d fuori scala (1-%d)", c.PeriodDays, MaxPeriodDays)
	}
	imp.titolo = pulisciRiga(c.Title)
	if utf8.RuneCountInString(imp.titolo) > maxTitolo {
		return imp, fmt.Errorf("title oltre %d caratteri", maxTitolo)
	}
	if imp.titolo == "" {
		imp.titolo = "Pacchetto di evidenze " + cat.Frameworks[imp.framework].Name
	}
	if len(c.WorkflowIDs) > MaxFiltri {
		return imp, fmt.Errorf("workflow_ids: al massimo %d valori", MaxFiltri)
	}
	visti := map[uint]bool{}
	for _, id := range c.WorkflowIDs {
		if id == 0 {
			return imp, fmt.Errorf("workflow_ids: 0 non è l'ID di un workflow")
		}
		if !visti[id] {
			visti[id] = true
			imp.workflow = append(imp.workflow, id)
		}
	}
	if s := strings.TrimSpace(c.Tag); s != "" {
		t, ok := findings.NormalizeTag(s)
		if !ok {
			return imp, fmt.Errorf("tag %q non valido (lettere, cifre e . _ : / -, al massimo %d caratteri)", troncato(s, 30), findings.MaxTagLength)
		}
		imp.tag = t
	}
	switch {
	case imp.maxFinding == 0:
		imp.maxFinding = DefaultMaxFindings
	case imp.maxFinding < 1 || imp.maxFinding > MaxFindings:
		return imp, fmt.Errorf("max_findings %d fuori scala (1-%d)", c.MaxFindings, MaxFindings)
	}
	if c.EvidenceBytes != nil {
		if *c.EvidenceBytes < 0 || *c.EvidenceBytes > MaxEvidenceBytes {
			return imp, fmt.Errorf("evidence_bytes %d fuori scala (0-%d)", *c.EvidenceBytes, MaxEvidenceBytes)
		}
		imp.evidenza = *c.EvidenceBytes
	}
	switch {
	case imp.maxByte == 0:
		imp.maxByte = DefaultMaxAttachmentBytes
	case imp.maxByte < 1024 || imp.maxByte > MaxAttachmentBytes:
		return imp, fmt.Errorf("max_attachment_bytes %d fuori scala (1024-%d)", c.MaxAttachmentBytes, MaxAttachmentBytes)
	}
	return imp, nil
}
