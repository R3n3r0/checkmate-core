package xform

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// rangoGravita ritorna il rango di una gravità (info 0 ... critical 4).
func rangoGravita(s string) (int, bool) {
	sev := plugincontract.Severity(strings.ToLower(strings.TrimSpace(s)))
	if !sev.Valid() {
		return 0, false
	}
	return sev.Rank(), true
}

// numero interpreta un numero finito in forma testuale.
func numero(s string) (float64, bool) {
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, false
	}
	return n, true
}

func vuoto(v any) bool {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case bool:
		return !t
	case float64:
		return t == 0
	case nil:
		return true
	}
	return false
}

// contiene verifica l'appartenenza: dentro una lista confronta gli elementi,
// altrimenti cerca la sottostringa.
func contiene(v any, needle string) bool {
	if list, ok := v.([]any); ok {
		for _, el := range list {
			if ToString(el) == needle {
				return true
			}
		}
		return false
	}
	return strings.Contains(ToString(v), needle)
}

// ToString rende un valore JSON in forma testuale confrontabile. I numeri
// passano da JSON come float64: 8080 deve leggersi "8080", non "8080.000000",
// altrimenti nessun confronto su una porta funzionerebbe.
func ToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	default:
		return fmt.Sprintf("%v", t)
	}
}
