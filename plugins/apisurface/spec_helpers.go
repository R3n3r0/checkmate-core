package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// decodifica legge JSON o YAML in un albero generico con mappe a chiavi
// stringa.
func decodifica(corpo []byte) (map[string]any, error) {
	t := bytes.TrimSpace(corpo)
	if len(t) == 0 {
		return nil, errors.New("documento vuoto")
	}
	var v any
	if t[0] == '{' {
		if err := json.Unmarshal(t, &v); err != nil {
			return nil, errors.New("JSON non valido")
		}
	} else {
		if t[0] == '<' {
			return nil, errors.New("e' una pagina HTML")
		}
		if err := yaml.Unmarshal(t, &v); err != nil {
			return nil, errors.New("YAML non valido")
		}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("il documento non e' un oggetto")
	}
	return m, nil
}

// leggiSchemi copia nome e tipo degli schemi di sicurezza (mai altri campi:
// una specifica puo' contenere esempi di token).
func leggiSchemi(v any, dst map[string]string) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for nome, def := range m {
		if len(dst) >= maxSchemi {
			return
		}
		tipo := ""
		if d, ok := def.(map[string]any); ok {
			tipo = stringa(d["type"])
			if sc := stringa(d["scheme"]); sc != "" {
				tipo += "/" + strings.ToLower(sc)
			}
		}
		dst[tronca(nome, 80)] = tronca(tipo, 40)
	}
}

// requisiti legge un elenco di security requirement. Ogni voce diventa i
// nomi dei suoi schemi uniti da "+" (in AND); una voce vuota {} diventa ""
// (accesso anonimo ammesso). presente e' falso se il campo manca: allora vale
// il livello superiore. "security: []" e' presente e vuoto: nessuna
// autenticazione.
func requisiti(v any) (out []string, presente bool) {
	if v == nil {
		return nil, false
	}
	l, ok := v.([]any)
	if !ok {
		return nil, false
	}
	for _, r := range l {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		nomi := make([]string, 0, len(m))
		for k := range m {
			nomi = append(nomi, tronca(k, 80))
		}
		sort.Strings(nomi)
		out = append(out, strings.Join(nomi, "+"))
	}
	return out, true
}

// parametriObbligatori dice se fra i parametri ce n'e' uno obbligatorio o in
// path. Un $ref non risolto conta come obbligatorio: nel dubbio niente probe.
func parametriObbligatori(v any) bool {
	for _, p := range lista(v) {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if _, ref := m["$ref"]; ref {
			return true
		}
		if m["required"] == true || stringa(m["in"]) == "path" || stringa(m["in"]) == "body" {
			return true
		}
	}
	return false
}

func corpoObbligatorio(op map[string]any) bool {
	rb, ok := op["requestBody"].(map[string]any)
	if !ok {
		return false
	}
	_, ref := rb["$ref"]
	return ref || rb["required"] == true
}

func stringa(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64, int, bool:
		return strings.TrimSpace(fmt.Sprint(x))
	}
	return ""
}

func lista(v any) []any {
	l, _ := v.([]any)
	return l
}
