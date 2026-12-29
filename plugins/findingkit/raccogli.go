package findingkit

import (
	"encoding/json"
	"sort"

	"go-va-continous-scanner/plugincontract"
)

// MaxFinding è il tetto ai finding letti in ingresso: lo stesso dell'host per
// run (services/findings.MaxPerRun). Oltre, il resto è scartato e contato.
const MaxFinding = 10000

// maxProfondita limita la discesa negli oggetti annidati.
const maxProfondita = 8

// Raccolta è il risultato di Raccogli.
type Raccolta struct {
	// Finding validi e senza doppioni, nell'ordine di arrivo.
	Finding []plugincontract.Finding
	// Porte d'ingresso che hanno portato un valore.
	Porte []string
	// Scartati sono gli elementi che sembravano finding ma non superano
	// Normalize; Doppioni quelli con un'impronta già vista; Oltre quelli
	// oltre MaxFinding.
	Scartati, Doppioni, Oltre int
}

// Raccogli estrae i finding dalle porte indicate di Input.Data, nell'ordine
// delle porte. Ogni valore può essere:
//   - una lista di finding (l'uscita findings di un nodo);
//   - una lista di liste (collect dopo un ciclo);
//   - un oggetto che contiene liste di finding (merge: {"a": [...], "b": [...]},
//     o l'esito di un plugin con un campo findings);
//   - un finding solo.
//
// Un oggetto è un finding se ha asset, kind e key stringhe. Le chiavi degli
// altri oggetti si visitano in ordine alfabetico: il risultato non dipende
// dall'ordine delle mappe.
func Raccogli(data map[string]any, porte ...string) Raccolta {
	var r Raccolta
	indice := map[string]int{}
	for _, p := range porte {
		v, ok := data[p]
		if !ok || v == nil {
			continue
		}
		r.Porte = append(r.Porte, p)
		v = normalizza(v)
		visita(v, 0, &r, indice)
	}
	return r
}

// normalizza fa fare al valore un giro per JSON: nel runtime .so può arrivare
// una slice tipizzata ([]plugincontract.Finding, []map[string]any).
func normalizza(v any) any {
	switch v.(type) {
	case []any, map[string]any:
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func visita(v any, prof int, r *Raccolta, indice map[string]int) {
	if prof > maxProfondita {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, el := range x {
			visita(el, prof+1, r, indice)
		}
	case map[string]any:
		if sembraFinding(x) {
			aggiungi(x, r, indice)
			return
		}
		chiavi := make([]string, 0, len(x))
		for k := range x {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		for _, k := range chiavi {
			visita(x[k], prof+1, r, indice)
		}
	}
}

func sembraFinding(m map[string]any) bool {
	for _, k := range []string{"asset", "kind", "key"} {
		if _, ok := m[k].(string); !ok {
			return false
		}
	}
	return true
}

func aggiungi(m map[string]any, r *Raccolta, indice map[string]int) {
	b, err := json.Marshal(m)
	if err != nil {
		r.Scartati++
		return
	}
	var f plugincontract.Finding
	if json.Unmarshal(b, &f) != nil || !f.Normalize() {
		r.Scartati++
		return
	}
	fp := f.Fingerprint()
	if i, dup := indice[fp]; dup {
		r.Doppioni++
		// Come l'host: a parità di impronta vince la gravità più alta.
		if f.Severity.Rank() > r.Finding[i].Severity.Rank() {
			r.Finding[i] = f
		}
		return
	}
	if len(r.Finding) >= MaxFinding {
		r.Oltre++
		return
	}
	indice[fp] = len(r.Finding)
	r.Finding = append(r.Finding, f)
}
