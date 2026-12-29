package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// indicizza trasforma una lista di oggetti in una mappa per chiave. Accetta
// anche un oggetto solo: e' il caso in cui a monte non c'e' un ciclo.
func indicizza(v any, chiave string, senzaMaiuscole bool) (map[string]any, error) {
	out := map[string]any{}
	var elementi []any
	switch t := v.(type) {
	case []any:
		elementi = t
	case nil:
		return nil, fmt.Errorf("dato assente")
	default:
		elementi = []any{v}
	}
	for i, el := range elementi {
		k, trovata := xform.Lookup(el, chiave)
		if !trovata {
			return nil, fmt.Errorf("la riga %d non ha la colonna chiave %q", i, chiave)
		}
		s := strings.TrimSpace(xform.ToString(k))
		if senzaMaiuscole {
			s = strings.ToLower(s)
		}
		if s == "" {
			return nil, fmt.Errorf("la riga %d ha la colonna chiave %q vuota", i, chiave)
		}
		out[s] = el
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessuna riga")
	}
	return out, nil
}

func ordinate(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
