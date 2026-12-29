package flow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// SostituisciParametri applica i valori alla config di un nodo. Una config
// senza segnaposto torna com'è, byte per byte.
func SostituisciParametri(config string, valori map[string]any) (string, error) {
	if !segnaposto.MatchString(config) {
		return config, nil
	}
	dec := json.NewDecoder(strings.NewReader(config))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("config non JSON: %w", err)
	}
	v, _, err := sostituisci(v, valori)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Un URL con & nella config non deve diventare &.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// sostituisci ritorna il valore con i segnaposto sostituiti; togli dice che
// era solo il segnaposto di un parametro senza valore, e va tolto.
func sostituisci(v any, valori map[string]any) (out any, togli bool, err error) {
	switch t := v.(type) {
	case string:
		return sostituisciTesto(t, valori)
	case []any:
		lista := make([]any, 0, len(t))
		for _, e := range t {
			intero := false
			if s, ok := e.(string); ok {
				intero = segnapostoIntero(s) != ""
			}
			e, togli, err := sostituisci(e, valori)
			if err != nil {
				return nil, false, err
			}
			if togli {
				continue
			}
			// Una lista al posto di un elemento ("hosts": ["{{params.altri}}"])
			// si appiattisce: è quello che intende chi la scrive.
			if sub, ok := e.([]any); ok && intero {
				lista = append(lista, sub...)
				continue
			}
			lista = append(lista, e)
		}
		return lista, false, nil
	case map[string]any:
		for k, e := range t {
			e, togli, err := sostituisci(e, valori)
			if err != nil {
				return nil, false, err
			}
			if togli {
				delete(t, k)
				continue
			}
			t[k] = e
		}
		return t, false, nil
	}
	return v, false, nil
}

// segnapostoIntero ritorna il nome del parametro se s è solo un segnaposto.
func segnapostoIntero(s string) string {
	m := segnaposto.FindStringSubmatchIndex(s)
	if m == nil || m[0] != 0 || m[1] != len(s) {
		return ""
	}
	return s[m[2]:m[3]]
}

func sostituisciTesto(s string, valori map[string]any) (any, bool, error) {
	if nome := segnapostoIntero(s); nome != "" {
		val, ok := valori[nome]
		if !ok {
			return nil, true, nil
		}
		return val, false, nil
	}
	var errLista error
	out := segnaposto.ReplaceAllStringFunc(s, func(m string) string {
		nome := segnaposto.FindStringSubmatch(m)[1]
		switch val := valori[nome].(type) {
		case string:
			return val
		case nil:
			return ""
		default:
			errLista = fmt.Errorf("il parametro lista %q va usato da solo nel campo, non dentro un testo", nome)
			return m
		}
	})
	if errLista != nil {
		return nil, false, errLista
	}
	return out, false, nil
}
