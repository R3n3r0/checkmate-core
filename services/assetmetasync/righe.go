package assetmetasync

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// appiattisci porta l'ingresso a una lista di righe: una lista di oggetti,
// la lista di liste di collect o un solo oggetto. I valori Go di un plugin
// .so fanno un giro per JSON.
func appiattisci(v any) ([]any, error) {
	switch t := v.(type) {
	case []any:
		out := make([]any, 0, len(t))
		for _, e := range t {
			if l, ok := e.([]any); ok {
				out = append(out, l...)
			} else {
				out = append(out, e)
			}
		}
		return out, nil
	case map[string]any:
		return []any{t}, nil
	case string, bool, float64, int:
		return nil, fmt.Errorf("rows deve essere una lista di oggetti o un oggetto, non un valore semplice")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("rows non leggibile: %w", err)
	}
	var g any
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, fmt.Errorf("rows non leggibile: %w", err)
	}
	switch g.(type) {
	case []any, map[string]any:
		return appiattisci(g)
	}
	return nil, fmt.Errorf("rows deve essere una lista di oggetti o un oggetto")
}

// valore legge il campo percorso (con il punto per i campi annidati).
func valore(m map[string]any, percorso string) any {
	if v, ok := m[percorso]; ok {
		return v
	}
	var cur any = m
	for _, p := range strings.Split(percorso, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		if cur, ok = mm[p]; !ok {
			return nil
		}
	}
	return cur
}

// presenteIn dice se la riga ha il campo, anche vuoto.
func presenteIn(m map[string]any, percorso string) bool {
	if _, ok := m[percorso]; ok {
		return true
	}
	return valore(m, percorso) != nil
}

// errTipo segnala un campo presente ma di un tipo che non si legge come
// testo; errAssente un campo che la riga non ha.
var (
	errTipo    = errors.New("tipo")
	errAssente = errors.New("assente")
)

// valoreTesto legge un campo come testo. err è nil se il campo c'è (anche
// vuoto), errAssente se manca, errTipo se non è un testo né un numero.
func valoreTesto(m map[string]any, percorso string) (string, error) {
	if !presenteIn(m, percorso) {
		return "", errAssente
	}
	v := valore(m, percorso)
	if v == nil {
		return "", nil
	}
	s, ok := testo(v)
	if !ok {
		return "", errTipo
	}
	return strings.TrimSpace(s), nil
}

// testo converte un valore semplice in testo.
func testo(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t), utf8.ValidString(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case json.Number:
		return t.String(), true
	}
	return "", false
}

// tagDi legge i tag: una lista di testi o un testo separato da virgole,
// punti e virgola o spazi. ok è false per un tipo che non si legge.
func tagDi(v any) ([]string, bool) {
	var grezzi []string
	switch t := v.(type) {
	case nil:
		return nil, true
	case string:
		grezzi = strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' })
	case []string:
		grezzi = t
	case []any:
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			grezzi = append(grezzi, s)
		}
	default:
		return nil, false
	}
	out := make([]string, 0, len(grezzi))
	for _, g := range grezzi {
		if g = strings.TrimSpace(g); g != "" {
			out = append(out, g)
		}
	}
	return out, true
}

// senzaDoppioni toglie i tag ripetuti (a meno delle maiuscole), tenendo il
// primo: un merge con tag già presenti non deve superare il tetto per
// doppioni che il salvataggio toglierebbe comunque.
func senzaDoppioni(tags []string) []string {
	visti := map[string]bool{}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		k := strings.ToLower(strings.TrimSpace(t))
		if !visti[k] {
			visti[k] = true
			out = append(out, t)
		}
	}
	return out
}

func campiOrdinati(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func troncato(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
