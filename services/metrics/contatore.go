package metrics

import (
	"fmt"
	"io"
	"math"
	"sync"
)

// --- Contatori ---

// Contatore è una famiglia di contatori con label.
type Contatore struct {
	famiglia
	mu     sync.Mutex
	serie  map[string]float64
	valori map[string][]string
}

// NuovoContatore registra un contatore in r.
func (r *Registro) NuovoContatore(nome, help string, etichette ...string) *Contatore {
	c := &Contatore{
		famiglia: famiglia{nome: nome, help: help, etichette: etichette},
		serie:    map[string]float64{},
		valori:   map[string][]string{},
	}
	r.registra(c)
	return c
}

// Inc incrementa di uno la serie con quei valori delle label.
func (c *Contatore) Inc(valori ...string) { c.Add(1, valori...) }

// Add somma v (non negativo) alla serie con quei valori delle label.
func (c *Contatore) Add(v float64, valori ...string) {
	c.controlla(valori)
	if v < 0 || math.IsNaN(v) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := chiave(valori)
	if _, ok := c.serie[k]; !ok {
		if len(c.serie) >= maxSerie {
			valori = tuttiAltro(len(valori))
			k = chiave(valori)
		}
		if _, ok := c.valori[k]; !ok {
			c.valori[k] = append([]string(nil), valori...)
		}
	}
	c.serie[k] += v
}

// Valore ritorna il valore corrente della serie (per i test).
func (c *Contatore) Valore(valori ...string) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serie[chiave(valori)]
}

func (c *Contatore) scrivi(w io.Writer) error {
	if err := c.intestazione(w, "counter"); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range chiaviOrdinate(c.serie) {
		if _, err := fmt.Fprintf(w, "%s%s %s\n", c.nome, c.etichetteTesto(c.valori[k]), numero(c.serie[k])); err != nil {
			return err
		}
	}
	return nil
}
