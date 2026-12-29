package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"sync"
)

// --- Istogrammi ---

// Istogramma è una famiglia di istogrammi con label e bucket fissi.
type Istogramma struct {
	famiglia
	bucket []float64
	mu     sync.Mutex
	serie  map[string]*serieIstogramma
}

type serieIstogramma struct {
	valori   []string
	conteggi []uint64 // uno per bucket, non cumulativi
	somma    float64
	totale   uint64
}

// NuovoIstogramma registra un istogramma in r. I bucket sono i limiti
// superiori, crescenti; +Inf è implicito.
func (r *Registro) NuovoIstogramma(nome, help string, bucket []float64, etichette ...string) *Istogramma {
	b := append([]float64(nil), bucket...)
	sort.Float64s(b)
	h := &Istogramma{
		famiglia: famiglia{nome: nome, help: help, etichette: etichette},
		bucket:   b,
		serie:    map[string]*serieIstogramma{},
	}
	r.registra(h)
	return h
}

// Osserva registra il valore v nella serie con quei valori delle label.
func (h *Istogramma) Osserva(v float64, valori ...string) {
	h.controlla(valori)
	if math.IsNaN(v) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := chiave(valori)
	s, ok := h.serie[k]
	if !ok {
		if len(h.serie) >= maxSerie {
			valori = tuttiAltro(len(valori))
			k = chiave(valori)
			s = h.serie[k]
		}
		if s == nil {
			s = &serieIstogramma{valori: append([]string(nil), valori...), conteggi: make([]uint64, len(h.bucket))}
			h.serie[k] = s
		}
	}
	for i, limite := range h.bucket {
		if v <= limite {
			s.conteggi[i]++
			break
		}
	}
	s.somma += v
	s.totale++
}

// Conteggio ritorna quante osservazioni ha la serie (per i test).
func (h *Istogramma) Conteggio(valori ...string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.serie[chiave(valori)]; ok {
		return s.totale
	}
	return 0
}

func (h *Istogramma) scrivi(w io.Writer) error {
	if err := h.intestazione(w, "histogram"); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, k := range chiaviOrdinate(h.serie) {
		s := h.serie[k]
		var cumulato uint64
		for i, limite := range h.bucket {
			cumulato += s.conteggi[i]
			if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", h.nome, h.etichetteTesto(s.valori, "le", numero(limite)), cumulato); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n%s_sum%s %s\n%s_count%s %d\n",
			h.nome, h.etichetteTesto(s.valori, "le", "+Inf"), s.totale,
			h.nome, h.etichetteTesto(s.valori), numero(s.somma),
			h.nome, h.etichetteTesto(s.valori), s.totale); err != nil {
			return err
		}
	}
	return nil
}
