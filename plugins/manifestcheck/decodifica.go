package manifestcheck

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Decodifica decodifica una config d'esempio in T come farebbe il plugin, ma
// rifiutando i campi sconosciuti: un refuso nel nome di un campo, che il
// plugin ignorerebbe in silenzio, qui è un errore.
func Decodifica[T any](raw json.RawMessage) (T, error) {
	var cfg T
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '{' {
		return cfg, errors.New("la config deve essere un oggetto JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	if dec.More() {
		return cfg, errors.New("dati in coda dopo l'oggetto")
	}
	return cfg, nil
}
