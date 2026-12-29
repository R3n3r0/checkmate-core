package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/detectengine"
)

// motoreDa costruisce il motore di questa esecuzione: il ruleset incorporato,
// eventualmente ESTESO o SOSTITUITO dalle regole fornite a runtime. Le regole
// arrivano come dati, non da file: dalla config (rules) e dalla porta
// d'ingresso rules (es. un nodo http che scarica un ruleset). detect resta
// senza effetti; il ruleset e' aggiornabile senza ricompilare.
func motoreDa(cfg config, regolePorta json.RawMessage) (*detectengine.Motore, error) {
	sorgenti := []struct {
		dati json.RawMessage
		dove string
	}{
		{cfg.Regole, "config"},
		{regolePorta, "porta rules"},
	}
	var custom []detectengine.Regola
	for _, s := range sorgenti {
		if len(s.dati) == 0 {
			continue
		}
		r, err := detectengine.CaricaRegole(s.dati)
		if err != nil {
			return nil, fmt.Errorf("regole da %s non valide: %w", s.dove, err)
		}
		custom = append(custom, r...)
	}
	if len(custom) == 0 {
		return detectengine.Builtin()
	}
	if cfg.SostituisciBuiltin {
		return detectengine.Compila(custom)
	}
	base, err := detectengine.RegoleBuiltin()
	if err != nil {
		return nil, err
	}
	return detectengine.Compila(append(base, custom...))
}

// regoleInput converte il valore della porta rules in JSON per CaricaRegole:
// accetta una stringa (testo JSON), del JSON grezzo, o un valore gia'
// decodificato (lista di regole) da un nodo a monte.
func regoleInput(v any) (json.RawMessage, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return json.RawMessage(s), nil
		}
		return nil, nil
	case json.RawMessage:
		return x, nil
	case []byte:
		return x, nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("regole in ingresso non serializzabili: %w", err)
		}
		return b, nil
	}
}
