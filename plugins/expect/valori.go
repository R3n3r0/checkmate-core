package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

func confrontaValori(atteso, reale any, comeInsieme, senzaMaiuscole bool) bool {
	if comeInsieme {
		a, r := insieme(atteso, senzaMaiuscole), insieme(reale, senzaMaiuscole)
		if len(a) != len(r) {
			return false
		}
		for i := range a {
			if a[i] != r[i] {
				return false
			}
		}
		return true
	}
	a, r := normale(atteso), normale(reale)
	if senzaMaiuscole {
		a, r = strings.ToLower(a), strings.ToLower(r)
	}
	return a == r
}

// normale rende confrontabile un valore che arriva da un CSV (sempre testo) con
// lo stesso valore prodotto da un plugin (numero, booleano, lista).
func normale(v any) string {
	if l, ok := v.([]any); ok {
		parti := make([]string, len(l))
		for i, el := range l {
			parti[i] = xform.ToString(el)
		}
		return strings.Join(parti, ",")
	}
	return strings.TrimSpace(xform.ToString(v))
}

// insieme scompone un valore in elementi ordinati. Un elenco puo' arrivare come
// lista JSON da un plugin o come cella "22,443" da un CSV: qui diventano la
// stessa cosa.
func insieme(v any, senzaMaiuscole bool) []string {
	var grezzi []string
	if l, ok := v.([]any); ok {
		for _, el := range l {
			grezzi = append(grezzi, xform.ToString(el))
		}
	} else {
		grezzi = strings.FieldsFunc(xform.ToString(v), func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
		})
	}
	out := make([]string, 0, len(grezzi))
	for _, g := range grezzi {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if senzaMaiuscole {
			g = strings.ToLower(g)
		}
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

func mostra(v any) string {
	s := normale(v)
	if s == "" {
		return "—"
	}
	return s
}

func riassunto(diff []map[string]any) string {
	const max = 4
	parti := make([]string, 0, max)
	for i, d := range diff {
		if i == max {
			parti = append(parti, fmt.Sprintf("e altre %d", len(diff)-max))
			break
		}
		switch d["esito"] {
		case "mancante":
			parti = append(parti, fmt.Sprintf("%s: atteso ma non trovato", d["key"]))
		case "non previsto":
			parti = append(parti, fmt.Sprintf("%s: trovato ma non previsto", d["key"]))
		default:
			parti = append(parti, fmt.Sprintf("%s/%s: atteso %s, trovato %s", d["key"], d["campo"], d["atteso"], d["reale"]))
		}
	}
	return fmt.Sprintf("%d differenze — %s", len(diff), strings.Join(parti, "; "))
}
