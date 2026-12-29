package findingkit

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strings"
)

// PorteIngresso sono le porte d'ingresso comuni ai plugin di analisi. L'engine
// tiene un solo valore per porta (più edge sulla stessa porta: ne resta uno),
// quindi per unire rami diversi senza un merge si usano porte diverse.
var PorteIngresso = []string{"findings", "findings_b", "findings_c"}

// Ingressi è la dichiarazione delle PorteIngresso per il manifest.
func Ingressi(descr string) []plugincontract.Port {
	return []plugincontract.Port{
		{Name: "findings", Type: plugincontract.TypeFindings, Description: descr, Required: true},
		{Name: "findings_b", Type: plugincontract.TypeFindings, Description: "Altri finding (un secondo ramo, senza bisogno di merge)"},
		{Name: "findings_c", Type: plugincontract.TypeFindings, Description: "Altri finding (un terzo ramo)"},
	}
}

// Completo dice se sono arrivati almeno attesi ingressi (minimo 1). Un plugin
// di analisi che emette finding derivati li emette solo se ha visto tutto ciò
// che si aspettava: un ramo a monte che non ha guardato (host giù, nessuna
// uscita findings) non spara il suo edge, e senza quel ramo i finding derivati
// che ne dipendono verrebbero risolti come se il problema fosse sparito.
func Completo(r Raccolta, attesi int) bool {
	if attesi <= 0 {
		attesi = 1
	}
	return len(r.Porte) >= attesi
}

// Elenco è una lista JSON che in config può arrivare anche come testo che la
// contiene: la console mostra le liste di oggetti (regole, voci) come una
// textarea, e ne salva il contenuto come stringa. I campi sconosciuti degli
// elementi sono rifiutati in entrambe le forme.
type Elenco[T any] []T

func (e *Elenco[T]) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*e = nil
			return nil
		}
		b = []byte(s)
	}
	if string(b) == "null" {
		*e = nil
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	var v []T
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("attesa una lista JSON: %w", err)
	}
	*e = v
	return nil
}

// LeggiConfig decodifica la config rifiutando i campi sconosciuti: un errore
// di battitura in una regola non deve passare in silenzio.
func LeggiConfig(raw json.RawMessage, dst any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("config non valida: %w", err)
	}
	return nil
}
