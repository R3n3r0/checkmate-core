package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// livelli ordina le severita'. L'ordine e' cio' che rende confrontabile una
// soglia: senza, "notifica solo il critico" non sarebbe esprimibile.
var livelli = []string{"info", "low", "medium", "high", "critical"}

func rango(s string) (int, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for i, l := range livelli {
		if l == s {
			return i, true
		}
	}
	return 0, false
}

// severita' risolve il livello: prima dal dato, poi dalla config, infine il
// default. Un percorso che punta a un livello sconosciuto non e' un errore —
// si ricade sulla severita' fissa — perche' il dato lo produce un plugin
// esterno e non e' detto usi la stessa scala.
func severita(cfg config, payload any) (string, error) {
	if p := strings.TrimSpace(cfg.SeveritaPath); p != "" {
		if v, ok := xform.Lookup(payload, p); ok {
			if s, ok := rango(xform.ToString(v)); ok {
				return livelli[s], nil
			}
		}
	}
	if s := strings.TrimSpace(cfg.Severita); s != "" {
		r, ok := rango(s)
		if !ok {
			return "", fmt.Errorf("severita' %q non valida: usa uno fra %s", cfg.Severita, strings.Join(livelli, ", "))
		}
		return livelli[r], nil
	}
	return "high", nil
}
