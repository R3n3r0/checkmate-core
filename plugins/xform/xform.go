// Package xform contiene la logica condivisa dai nodi di elaborazione: quei
// nodi che non scansionano nulla, ma adattano i dati che passano fra un plugin
// e l'altro.
//
// Servono perché due plugin utili possono non combaciare: uno produce un
// oggetto ricco, quello a valle vuole un singolo campo. Invece di costringere
// ogni autore a prevedere ogni forma possibile, si mette un nodo in mezzo.
package xform

import (
	"strconv"
	"strings"
)

// Lookup naviga un valore JSON deserializzato seguendo un percorso a punti.
// Gli indici numerici attraversano gli array: "porte.0" è il primo elemento.
// Un percorso vuoto restituisce il valore stesso.
//
// Il secondo valore di ritorno dice se il percorso è stato risolto: distinguere
// "assente" da "presente ma nullo" è ciò che permette a filter di decidere e ai
// nodi a valle di non attivarsi.
func Lookup(value any, path string) (any, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return value, true
	}
	current := value
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		next, ok := step(current, seg)
		if !ok {
			return nil, false
		}
		current = next
	}
	return current, true
}

func step(value any, seg string) (any, bool) {
	switch v := value.(type) {
	case map[string]any:
		got, ok := v[seg]
		return got, ok
	case []any:
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= len(v) {
			return nil, false
		}
		return v[idx], true
	default:
		return nil, false
	}
}

// SoloValore estrae l'unico valore da una mappa di dati in ingresso. I nodi di
// elaborazione hanno una sola porta di ingresso, ma l'engine consegna i dati
// indicizzati per nome porta: questo evita di ripetere la stessa
// disambiguazione in ogni plugin.
func SoloValore(data map[string]any, porta string) (any, bool) {
	if data == nil {
		return nil, false
	}
	if v, ok := data[porta]; ok {
		return v, true
	}
	// Tolleranza: se l'edge è stato collegato a una porta con altro nome ma il
	// dato è uno solo, è chiaramente quello che intendeva l'utente.
	if len(data) == 1 {
		for _, v := range data {
			return v, true
		}
	}
	return nil, false
}
