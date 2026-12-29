package main

import (
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	Rules findingkit.Elenco[Regola] `json:"rules"`
}

func leggiConfig(raw json.RawMessage) ([]Regola, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return nil, err
	}
	if len(c.Rules) > maxRegole {
		return nil, fmt.Errorf("rules: al massimo %d regole", maxRegole)
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		r.indice = i
		if err := r.prepara(); err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return c.Rules, nil
}

// regoleDaIngresso aggiunge alle regole della config quelle arrivate sulla
// porta rules (una lista o il testo JSON che la contiene), con la stessa
// validazione: anche una regola prodotta da un nodo deve avere motivo e, per
// suppress, scadenza. Il tetto di maxRegole vale per il totale.
func regoleDaIngresso(regole []Regola, v any) ([]Regola, error) {
	if v == nil {
		return regole, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("porta rules: valore non serializzabile")
	}
	var extra findingkit.Elenco[Regola]
	if err := extra.UnmarshalJSON(b); err != nil {
		return nil, fmt.Errorf("porta rules: %w", err)
	}
	if len(regole)+len(extra) > maxRegole {
		return nil, fmt.Errorf("porta rules: %d regole oltre alle %d della config, al massimo %d in tutto", len(extra), len(regole), maxRegole)
	}
	for i := range extra {
		r := extra[i]
		r.indice = len(regole)
		if err := r.prepara(); err != nil {
			return nil, fmt.Errorf("porta rules[%d]: %w", i, err)
		}
		regole = append(regole, r)
	}
	return regole, nil
}
