package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

func sommario(cfg config, payload any, titolo, sev string) string {
	if p := strings.TrimSpace(cfg.SommarioPath); p != "" {
		if v, ok := xform.Lookup(payload, p); ok {
			if s := xform.ToString(v); s != "" {
				return s
			}
		}
	}
	b, err := json.Marshal(payload)
	if err != nil || len(b) == 0 {
		return fmt.Sprintf("[%s] %s", strings.ToUpper(sev), titolo)
	}
	const max = 300
	s := string(b)
	if len(s) > max {
		s = s[:max] + "…"
	}
	return fmt.Sprintf("[%s] %s → %s", strings.ToUpper(sev), titolo, s)
}

// impronta identifica l'allarme. L'hash si calcola su un JSON con le chiavi
// ordinate: due esecuzioni che trovano lo stesso problema devono produrre la
// stessa impronta, e l'ordine delle chiavi di una mappa in Go non e' stabile.
func impronta(cfg config, payload any) string {
	if p := strings.TrimSpace(cfg.ImprontaPath); p != "" {
		if v, ok := xform.Lookup(payload, p); ok {
			if s := xform.ToString(v); s != "" {
				return s
			}
		}
	}
	h := sha256.Sum256([]byte(canonico(payload)))
	return hex.EncodeToString(h[:])[:16]
}

func canonico(v any) string {
	switch t := v.(type) {
	case map[string]any:
		chiavi := make([]string, 0, len(t))
		for k := range t {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range chiavi {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(k)
			b.WriteByte(':')
			b.WriteString(canonico(t[k]))
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		var b strings.Builder
		b.WriteByte('[')
		for i, el := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonico(el))
		}
		b.WriteByte(']')
		return b.String()
	default:
		return xform.ToString(v)
	}
}
