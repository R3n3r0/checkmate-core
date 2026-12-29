package nodo

import (
	"fmt"
	"sort"
	"strings"
)

// canonica visita v con lo schema sc; dove è il percorso per gli errori.
func canonica(v any, sc map[string]any, dove string, prof int) (any, bool, error) {
	if sc == nil || prof > maxProfonditaChiavi {
		return v, false, nil
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := sc["properties"].(map[string]any)
		if len(props) == 0 {
			return v, false, nil
		}
		out := make(map[string]any, len(x))
		cambiata := false
		// Le chiavi identiche a una proprietà prima, così una chiave da
		// rinominare trova il doppione qualunque sia l'ordine.
		for k, val := range x {
			if _, ok := props[k]; ok {
				out[k] = val
			}
		}
		// Le altre in ordine, perché l'errore sia sempre lo stesso.
		altre := make([]string, 0, len(x))
		for k := range x {
			if _, ok := props[k]; !ok {
				altre = append(altre, k)
			}
		}
		sort.Strings(altre)
		for _, k := range altre {
			val := x[k]
			nome, err := proprietaDi(k, props, dove)
			if err != nil {
				return nil, false, err
			}
			if nome == "" {
				// Senza corrispondenza: resta com'è. Non può coincidere con
				// un nome canonico, che sarebbe una proprietà.
				out[k] = val
				continue
			}
			if _, gia := out[nome]; gia {
				return nil, false, fmt.Errorf("config: la chiave %q è un altro modo di scrivere %q, che c'è già%s: tienine una sola", k, nome, inDove(dove))
			}
			out[nome] = val
			cambiata = true
		}
		for k, val := range out {
			ps, _ := props[k].(map[string]any)
			nv, c, err := canonica(val, ps, percorso(dove, k), prof+1)
			if err != nil {
				return nil, false, err
			}
			if c {
				out[k] = nv
				cambiata = true
			}
		}
		if !cambiata {
			return v, false, nil
		}
		return out, true, nil
	case []any:
		var out []any
		for i, el := range x {
			var es map[string]any
			switch it := sc["items"].(type) {
			case map[string]any:
				es = it
			case []any:
				if i < len(it) {
					es, _ = it[i].(map[string]any)
				}
			}
			nv, c, err := canonica(el, es, fmt.Sprintf("%s[%d]", dove, i), prof+1)
			if err != nil {
				return nil, false, err
			}
			if c {
				if out == nil {
					out = append([]any(nil), x...)
				}
				out[i] = nv
			}
		}
		if out == nil {
			return v, false, nil
		}
		return out, true, nil
	}
	return v, false, nil
}

// proprietaDi è la proprietà di props che corrisponde a k con EqualFold (k
// non è identica a nessuna); "" se nessuna, un errore se più d'una.
func proprietaDi(k string, props map[string]any, dove string) (string, error) {
	trovata := ""
	for p := range props {
		if !strings.EqualFold(k, p) {
			continue
		}
		if trovata != "" {
			a, b := trovata, p
			if b < a {
				a, b = b, a
			}
			return "", fmt.Errorf("config: la chiave %q corrisponde a più campi dello schema (%q, %q)%s: scrivila come uno dei due", k, a, b, inDove(dove))
		}
		trovata = p
	}
	return trovata, nil
}

func percorso(dove, k string) string {
	if dove == "" {
		return k
	}
	return dove + "." + k
}

func inDove(dove string) string {
	if dove == "" {
		return ""
	}
	return " in " + dove
}
