package nodo

import (
	"encoding/json"
	"strings"
)

// chiaviDaiPercorsi sono le chiavi, in minuscolo, indicate dai valori dei
// campi *_path della config: l'ultimo segmento che non è un indice.
func chiaviDaiPercorsi(config json.RawMessage) map[string]bool {
	out := map[string]bool{}
	var radice any
	if len(config) == 0 || json.Unmarshal(config, &radice) != nil {
		return out
	}
	visite := 0
	var visita func(v any, livello int)
	visita = func(v any, livello int) {
		visite++
		if visite > MaxVisite || livello > MaxProfondita {
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				visita(e, livello+1)
			}
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && strings.HasSuffix(strings.ToLower(k), "_path") {
					// xform.Lookup toglie gli spazi solo ai bordi del
					// percorso: "r. h" legge la chiave " h", con lo spazio.
					// Si tengono entrambe le forme.
					segmenti := strings.Split(strings.TrimSpace(s), ".")
					for i := len(segmenti) - 1; i >= 0; i-- {
						if seg := segmenti[i]; seg != "" && !soloCifre(seg) {
							out[strings.ToLower(seg)] = true
							if t := strings.TrimSpace(seg); t != "" {
								out[strings.ToLower(t)] = true
							}
							break
						}
					}
					continue
				}
				visita(e, livello+1)
			}
		}
	}
	visita(radice, 0)
	return out
}

// soloCifre dice se s ha solo cifre: un indice di xform.Lookup.
func soloCifre(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
