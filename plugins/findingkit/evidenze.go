package findingkit

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strconv"
	"strings"
)

// --- evidenze -------------------------------------------------------------

// Vero interpreta un'evidenza come booleano in modo tollerante: true, "true",
// "yes", "1", un numero diverso da zero, un oggetto o una lista non vuoti
// (per esempio i dettagli del catalogo KEV).
func Vero(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "yes", "si", "sì", "1", "y":
			return true
		}
		return false
	case float64:
		return x != 0
	case int:
		return x != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return false
}

// Numero interpreta un valore come numero: float64, int, stringa numerica.
func Numero(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

// Testo rende un valore JSON come stringa confrontabile.
func Testo(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// Campo legge un percorso a punti dentro un valore JSON deserializzato.
func Campo(v any, percorso string) (any, bool) {
	cur := v
	for _, seg := range strings.Split(percorso, ".") {
		if seg == "" {
			continue
		}
		switch x := cur.(type) {
		case map[string]any:
			n, ok := x[seg]
			if !ok {
				return nil, false
			}
			cur = n
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			cur = x[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// Mappa è la forma map[string]any di un finding, la stessa che i plugin
// mettono in Output.Data, più l'impronta.
func Mappa(f plugincontract.Finding) map[string]any {
	m := plugincontract.FindingsData([]plugincontract.Finding{f})[0].(map[string]any)
	m["fingerprint"] = f.Fingerprint()
	return m
}

// Tronca taglia s a n caratteri, con "…" se ha tagliato.
func Tronca(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Arrotonda a due decimali, per punteggi leggibili e stabili.
func Arrotonda(x float64) float64 {
	if x < 0 {
		return -Arrotonda(-x)
	}
	return float64(int64(x*100+0.5)) / 100
}
