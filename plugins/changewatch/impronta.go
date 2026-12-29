package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// NormalizzaImpronta accetta un SHA-256 in esadecimale, con o senza i due
// punti e il prefisso "sha256:", e lo riduce a 64 cifre minuscole.
func NormalizzaImpronta(s string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(s))
	n = strings.TrimPrefix(n, "sha256:")
	n = strings.NewReplacer(":", "", " ", "").Replace(n)
	if b, err := hex.DecodeString(n); err != nil || len(b) != 32 {
		return "", fmt.Errorf("impronta %q non valida: attesi 64 caratteri esadecimali (SHA-256)", tronca(s, 80))
	}
	return n, nil
}

// applicaAttese aggiunge le impronte arrivate sulla porta expected agli
// oggetti che non ne hanno in configurazione. Accetta un oggetto {id:
// impronta | [impronte]} o una lista di {id, expected}.
func applicaAttese(oggetti []*oggetto, v any) error {
	if v == nil {
		return nil
	}
	mappa := map[string]any{}
	switch x := v.(type) {
	case map[string]any:
		mappa = x
	case []any:
		for _, el := range x {
			m, ok := el.(map[string]any)
			if !ok {
				return fmt.Errorf("expected in ingresso: atteso un oggetto {id: impronta} o una lista di {id, expected}")
			}
			id := strings.TrimSpace(xform.ToString(m["id"]))
			if id == "" {
				return fmt.Errorf("expected in ingresso: elemento senza id")
			}
			mappa[id] = m["expected"]
		}
	default:
		return fmt.Errorf("expected in ingresso: atteso un oggetto {id: impronta} o una lista di {id, expected}")
	}
	if len(mappa) > maxWatch*2 {
		return fmt.Errorf("expected in ingresso: %d voci, al massimo %d", len(mappa), maxWatch*2)
	}
	for _, o := range oggetti {
		val, ok := mappa[o.chiave]
		if !ok || len(o.attese) > 0 {
			continue
		}
		var grezze []string
		switch y := val.(type) {
		case string:
			grezze = []string{y}
		case []any:
			for _, e := range y {
				grezze = append(grezze, xform.ToString(e))
			}
		case []string:
			grezze = y
		default:
			return fmt.Errorf("expected in ingresso per %q: attesa un'impronta o una lista di impronte", o.chiave)
		}
		if len(grezze) > maxAttese {
			return fmt.Errorf("expected in ingresso per %q: %d impronte, al massimo %d", o.chiave, len(grezze), maxAttese)
		}
		for _, g := range grezze {
			n, err := NormalizzaImpronta(g)
			if err != nil {
				return fmt.Errorf("expected in ingresso per %q: %w", o.chiave, err)
			}
			o.attese = append(o.attese, n)
		}
	}
	return nil
}
