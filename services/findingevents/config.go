package findingevents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
)

// Config è la config del nodo.
type Config struct {
	MinSeverity    string `json:"min_severity"`
	Kind           string `json:"kind"`
	Host           string `json:"host"`
	IgnoreEvidence bool   `json:"ignore_evidence"`
	MaxFindings    int    `json:"max_findings"`
	// IncludeSuppressed tiene anche nuovi, riaperti e cambiati dei finding
	// soppressi dal triage (falsi positivi, rischi accettati non scaduti).
	// I risolti passano sempre: chiudere un avviso non fa rumore.
	IncludeSuppressed bool `json:"include_suppressed"`
}

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti.
func parseConfig(raw json.RawMessage) (Config, plugincontract.Severity, int, error) {
	var c Config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, "", 0, fmt.Errorf("config non valida: %w", err)
		}
	}
	soglia := plugincontract.SeverityInfo
	if s := strings.ToLower(strings.TrimSpace(c.MinSeverity)); s != "" {
		soglia = plugincontract.Severity(s)
		if !soglia.Valid() {
			return c, "", 0, fmt.Errorf("min_severity %q non valida (info, low, medium, high, critical)", troncato(c.MinSeverity, 30))
		}
	}
	c.Kind, c.Host = strings.TrimSpace(c.Kind), strings.ToLower(strings.TrimSpace(c.Host))
	if len(c.Kind) > 100 || len(c.Host) > 255 {
		return c, "", 0, fmt.Errorf("kind o host troppo lunghi")
	}
	max := c.MaxFindings
	switch {
	case max == 0:
		max = DefaultMaxFindings
	case max < 1 || max > MaxFindings:
		return c, "", 0, fmt.Errorf("max_findings %d fuori scala (1-%d)", c.MaxFindings, MaxFindings)
	}
	return c, soglia, max, nil
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
