package runctx

import (
	"strings"
	"sync"
)

// minSegreto è la lunghezza minima di un segreto da mascherare: un valore
// corto comparirebbe per caso in testi che non c'entrano.
const minSegreto = 16

// Maschera è il testo che prende il posto di un segreto negli output salvati.
const Maschera = "[segreto mascherato]"

// Segreti sono i valori che un nodo passa ai nodi a valle (un link firmato
// per notify) ma che non devono restare nel database: chi legge il dettaglio
// di un run, anche con il ruolo viewer, non deve poterli riusare. È sicuro
// per l'uso concorrente.
type Segreti struct {
	mu     sync.Mutex
	valori []string
}

// Registra aggiunge un segreto; i valori più corti di minSegreto si ignorano.
func (s *Segreti) Registra(v string) {
	if s == nil || len(v) < minSegreto {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.valori {
		if x == v {
			return
		}
	}
	s.valori = append(s.valori, v)
}

// Maschera sostituisce ogni segreto registrato in testo.
func (s *Segreti) Maschera(testo string) string {
	if s == nil {
		return testo
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.valori {
		if strings.Contains(testo, v) {
			testo = strings.ReplaceAll(testo, v, Maschera)
		}
	}
	return testo
}
