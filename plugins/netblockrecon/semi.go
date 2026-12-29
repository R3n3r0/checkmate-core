package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// semiDaIngresso legge i semi dal nodo a monte: una stringa, una lista o un
// oggetto (seed_path). I valori che non sono semi sono scartati con un
// avviso.
func semiDaIngresso(cfg config, dati map[string]any) ([]seme, []string, error) {
	v, ok := xform.SoloValore(dati, "seeds")
	if !ok {
		return nil, nil, fmt.Errorf("semi mancanti: indicali in configurazione (seeds) o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.SeedPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return nil, nil, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	var valori []string
	switch t := v.(type) {
	case string:
		valori = strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ';' || r == '\n' })
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				valori = append(valori, s)
			}
		}
	case []string:
		valori = t
	default:
		return nil, nil, fmt.Errorf("i semi in ingresso non sono una stringa né una lista: indica seed_path")
	}
	var out []seme
	scartati := 0
	for _, s := range valori {
		if x, err := validaSeme(s); err == nil {
			out = aggiungiSeme(out, x)
		} else {
			scartati++
		}
	}
	var avvisi []string
	if scartati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d valori in ingresso non sono semi validi e sono stati ignorati", scartati))
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("nessun seme valido nel dato in ingresso")
	}
	if len(out) > maxSemi {
		return nil, nil, fmt.Errorf("%d semi in ingresso, oltre il massimo di %d", len(out), maxSemi)
	}
	return out, avvisi, nil
}
