package findingkit

import (
	"encoding/json"
	"sort"
)

// RaccoltaRelazioni e' il risultato di RaccogliRelazioni.
type RaccoltaRelazioni struct {
	// Relazioni valide e senza doppioni, nell'ordine di arrivo.
	Relazioni []Relazione
	// Scartate non superano Valida; Doppioni hanno una Chiave gia' vista;
	// Oltre sono oltre MaxRelazioni.
	Scartate, Doppioni, Oltre int
}

// RaccogliRelazioni legge le relazioni dalle porte indicate, nelle stesse
// forme di Raccogli: una lista, una lista di liste (collect), un oggetto che
// contiene liste (merge), una relazione sola. Un oggetto e' una relazione se
// ha src, dst e type stringhe.
func RaccogliRelazioni(data map[string]any, porte ...string) RaccoltaRelazioni {
	var r RaccoltaRelazioni
	viste := map[string]bool{}
	for _, p := range porte {
		v, ok := data[p]
		if !ok || v == nil {
			continue
		}
		visitaRelazioni(normalizza(v), 0, &r, viste)
	}
	return r
}

func visitaRelazioni(v any, prof int, r *RaccoltaRelazioni, viste map[string]bool) {
	if prof > maxProfondita {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, el := range x {
			visitaRelazioni(el, prof+1, r, viste)
		}
	case map[string]any:
		if sembraRelazione(x) {
			aggiungiRelazione(x, r, viste)
			return
		}
		chiavi := make([]string, 0, len(x))
		for k := range x {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		for _, k := range chiavi {
			visitaRelazioni(x[k], prof+1, r, viste)
		}
	}
}

func sembraRelazione(m map[string]any) bool {
	for _, k := range []string{"src", "dst", "type"} {
		if _, ok := m[k].(string); !ok {
			return false
		}
	}
	return true
}

func aggiungiRelazione(m map[string]any, r *RaccoltaRelazioni, viste map[string]bool) {
	b, err := json.Marshal(m)
	if err != nil {
		r.Scartate++
		return
	}
	var rel Relazione
	if json.Unmarshal(b, &rel) != nil || rel.Valida() != nil {
		r.Scartate++
		return
	}
	if viste[rel.Chiave()] {
		r.Doppioni++
		return
	}
	if len(r.Relazioni) >= MaxRelazioni {
		r.Oltre++
		return
	}
	viste[rel.Chiave()] = true
	r.Relazioni = append(r.Relazioni, rel)
}
