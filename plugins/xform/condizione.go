package xform

import (
	"fmt"
	"math"
	"strings"
)

// Condizione è il predicato usato dai nodi filter e list-ops.
type Condizione struct {
	// Path individua il valore da esaminare dentro il dato in ingresso.
	Path string
	// Op è il confronto: exists, equals, contains, not_empty, oppure uno dei
	// confronti d'ordine gt, gte, lt, lte (anche nella forma >, >=, <, <=).
	Op string
	// Value è il termine di paragone per equals, contains e i confronti
	// d'ordine: per questi ultimi un numero ("0.5", "7") o una gravità
	// ("high"), che si confronta per rango (info < low < medium < high <
	// critical).
	Value string
}

// operatoriOrdine traduce la forma simbolica nella forma canonica.
var operatoriOrdine = map[string]string{
	"gt": "gt", "gte": "gte", "lt": "lt", "lte": "lte",
	">": "gt", ">=": "gte", "<": "lt", "<=": "lte",
}

// Valuta applica la condizione al dato in ingresso.
func (c Condizione) Valuta(input any) (bool, error) {
	if op, ok := operatoriOrdine[strings.TrimSpace(c.Op)]; ok {
		// Il termine di paragone si valida prima di guardare il dato: una
		// config sbagliata deve fallire sempre, non solo quando il campo c'è.
		soglia, gravita, err := terminePerOrdine(c.Value)
		if err != nil {
			return false, err
		}
		got, trovato := Lookup(input, c.Path)
		if !trovato {
			return false, nil
		}
		return confrontaOrdine(got, op, soglia, gravita), nil
	}

	got, trovato := Lookup(input, c.Path)

	switch c.Op {
	case "", "exists":
		return trovato && got != nil, nil
	case "not_empty":
		if !trovato || got == nil {
			return false, nil
		}
		return !vuoto(got), nil
	case "equals":
		if !trovato {
			return false, nil
		}
		return ToString(got) == c.Value, nil
	case "contains":
		if !trovato {
			return false, nil
		}
		return contiene(got, c.Value), nil
	default:
		return false, fmt.Errorf("operatore non supportato: %q (usa exists|not_empty|equals|contains|gt|gte|lt|lte)", c.Op)
	}
}

// terminePerOrdine interpreta il valore di un confronto d'ordine: una
// gravità (ritorna gravita=true e il rango) o un numero finito.
func terminePerOrdine(v string) (float64, bool, error) {
	v = strings.TrimSpace(v)
	if r, ok := rangoGravita(v); ok {
		return float64(r), true, nil
	}
	n, ok := numero(v)
	if !ok {
		return 0, false, fmt.Errorf("valore di confronto %q non valido: serve un numero (es. 0.5) o una gravità (info, low, medium, high, critical)", v)
	}
	return n, false, nil
}

// confrontaOrdine applica op fra il dato e la soglia. Un dato che non è del
// tipo giusto (un testo dove serve un numero, una gravità sconosciuta, una
// lista) non soddisfa la condizione: è il dato, non la config, a essere fuori
// forma.
func confrontaOrdine(got any, op string, soglia float64, gravita bool) bool {
	var x float64
	if gravita {
		s, ok := got.(string)
		if !ok {
			return false
		}
		r, ok := rangoGravita(s)
		if !ok {
			return false
		}
		x = float64(r)
	} else {
		var ok bool
		if x, ok = comeNumero(got); !ok {
			return false
		}
	}
	switch op {
	case "gt":
		return x > soglia
	case "gte":
		return x >= soglia
	case "lt":
		return x < soglia
	default:
		return x <= soglia
	}
}

// comeNumero legge un numero finito da un valore JSON: un float64, un intero
// (runtime .so) o un testo numerico ("7").
func comeNumero(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, !math.IsNaN(t) && !math.IsInf(t, 0)
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case string:
		return numero(t)
	}
	return 0, false
}
