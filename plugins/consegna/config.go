package consegna

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// LeggiConfig decodifica la config del nodo rifiutando i campi sconosciuti:
// un refuso ("api_tokn_env") non deve passare inosservato, soprattutto in
// un nodo che scrive su sistemi esterni.
func LeggiConfig(raw json.RawMessage, cfg any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("config non valida: %w", err)
	}
	return nil
}

// Mappa e' un campo di config chiave→valore che accetta sia un oggetto JSON
// sia una stringa "chiave=valore, chiave=valore": il form della console non
// sa disegnare oggetti, e la stringa e' l'unico modo di compilarlo da li'.
type Mappa map[string]string

func (m *Mappa) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*m = nil
		return nil
	}
	out := Mappa{}
	if len(b) > 0 && b[0] == '{' {
		var grezza map[string]string
		if err := json.Unmarshal(b, &grezza); err != nil {
			return fmt.Errorf("atteso un oggetto di stringhe o \"chiave=valore, ...\"")
		}
		for k, v := range grezza {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
		*m = out
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("atteso un oggetto di stringhe o \"chiave=valore, ...\"")
	}
	for _, coppia := range strings.Split(s, ",") {
		coppia = strings.TrimSpace(coppia)
		if coppia == "" {
			continue
		}
		k, v, ok := strings.Cut(coppia, "=")
		if !ok {
			return fmt.Errorf("%q non e' nella forma chiave=valore", coppia)
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	*m = out
	return nil
}

// Lista e' una lista di stringhe che accetta anche una stringa sola separata
// da virgole.
type Lista []string

func (l *Lista) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*l = nil
		return nil
	}
	var grezza []string
	if len(b) > 0 && b[0] == '[' {
		if err := json.Unmarshal(b, &grezza); err != nil {
			return fmt.Errorf("attesa una lista di stringhe")
		}
	} else {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("attesa una lista di stringhe")
		}
		grezza = strings.Split(s, ",")
	}
	var out Lista
	for _, v := range grezza {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	*l = out
	return nil
}
