package main

import (
	"bytes"
	"encoding/json"
	"mime"
	"sort"
	"strings"
)

func tipoMedia(r *Risposta) string {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return strings.ToLower(ct)
}

// html dice se la risposta e' una pagina HTML: per tipo o per contenuto.
func html(r *Risposta) bool {
	if tipoMedia(r) == "text/html" {
		return true
	}
	inizio := strings.ToLower(strings.TrimSpace(string(r.Corpo[:min(len(r.Corpo), 512)])))
	return strings.HasPrefix(inizio, "<!doctype html") || strings.HasPrefix(inizio, "<html") || strings.Contains(inizio, "<head>")
}

// oggettoJSON interpreta il corpo come oggetto JSON. Un corpo troncato a
// maxCorpo non si interpreta: e' un JSON rotto.
func oggettoJSON(r *Risposta) (map[string]any, bool) {
	if r.Status != 200 || len(r.Corpo) >= maxCorpo {
		return nil, false
	}
	t := bytes.TrimSpace(r.Corpo)
	if len(t) == 0 || t[0] != '{' {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal(t, &m); err != nil {
		return nil, false
	}
	return m, true
}

func chiaviOrdinate(m map[string]any, n int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, tronca(k, 64))
	}
	sort.Strings(out)
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func stringhe(v []any, n int) []string {
	out := []string{}
	for _, x := range v {
		if s, ok := x.(string); ok && len(out) < n {
			out = append(out, tronca(s, 64))
		}
	}
	return out
}
