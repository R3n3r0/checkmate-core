package flow

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"strings"
	"unicode"
	"unicode/utf8"
)

// valoreDi porta v nella forma del tipo del parametro: una stringa senza
// spazi ai lati, o una lista di stringhe senza vuote. Per comodità una
// stringa con virgole o a capo vale come lista per un parametro list, così il
// modulo della console può usare un campo di testo.
func valoreDi(d dto.WorkflowParam, v any) (any, error) {
	switch d.Type {
	case ParamString:
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("deve essere un testo")
		}
		return testoValido(s)
	case ParamList:
		var elementi []any
		switch t := v.(type) {
		case []any:
			elementi = t
		case []string:
			for _, e := range t {
				elementi = append(elementi, e)
			}
		case string:
			for _, e := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == '\n' }) {
				elementi = append(elementi, e)
			}
		default:
			return nil, fmt.Errorf("deve essere una lista di testi")
		}
		if len(elementi) > MaxElementiLista {
			return nil, fmt.Errorf("al massimo %d elementi", MaxElementiLista)
		}
		lista := make([]any, 0, len(elementi))
		visti := map[string]bool{}
		for _, e := range elementi {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("deve essere una lista di testi")
			}
			s, err := testoValido(s)
			if err != nil {
				return nil, err
			}
			if s != "" && !visti[s] {
				visti[s] = true
				lista = append(lista, s)
			}
		}
		return lista, nil
	}
	return nil, fmt.Errorf("tipo %q sconosciuto", d.Type)
}

func testoValido(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("testo non UTF-8")
	}
	s = strings.TrimSpace(s)
	if len(s) > MaxValoreBytes {
		return "", fmt.Errorf("testo oltre %d byte", MaxValoreBytes)
	}
	if haControllo(s) {
		return "", fmt.Errorf("caratteri di controllo non ammessi")
	}
	return s, nil
}

func vuoto(v any) bool {
	switch t := v.(type) {
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	}
	return v == nil
}

// haControllo dice se s contiene caratteri di controllo o di formato
// invisibili (bidi override, zero width).
func haControllo(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

func clipParam(s string) string {
	if utf8.RuneCountInString(s) <= 40 {
		return s
	}
	return string([]rune(s)[:40]) + "…"
}
