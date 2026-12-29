package metrics

import (
	"fmt"
	"io"
)

// --- Gauge calcolati alla lettura ---

// Campione è un valore di un gauge con i valori delle sue label.
type Campione struct {
	Valori []string
	Valore float64
}

// Gauge è una famiglia di gauge il cui valore si calcola a ogni lettura.
type Gauge struct {
	famiglia
	leggi func() ([]Campione, error)
}

// NuovoGauge crea un gauge calcolato da leggi a ogni scrittura. Non va in un
// registro condiviso: lo usa chi ha i dati (il controller, col database).
func NuovoGauge(nome, help string, leggi func() ([]Campione, error), etichette ...string) *Gauge {
	return &Gauge{famiglia: famiglia{nome: nome, help: help, etichette: etichette}, leggi: leggi}
}

// Scrivi scrive il gauge.
func (g *Gauge) Scrivi(w io.Writer) error { return g.scrivi(w) }

func (g *Gauge) scrivi(w io.Writer) error {
	campioni, err := g.leggi()
	if err != nil {
		return err
	}
	if err := g.intestazione(w, "gauge"); err != nil {
		return err
	}
	for _, c := range campioni {
		g.controlla(c.Valori)
		if _, err := fmt.Fprintf(w, "%s%s %s\n", g.nome, g.etichetteTesto(c.Valori), numero(c.Valore)); err != nil {
			return err
		}
	}
	return nil
}

// ScriviContatore scrive un contatore il cui valore viene da fuori (il
// database): stesse regole del gauge, tipo counter.
func ScriviContatore(w io.Writer, nome, help string, etichette []string, campioni []Campione) error {
	return scriviCampioni(w, "counter", nome, help, etichette, campioni)
}

// ScriviGauge scrive un gauge con i campioni dati, già calcolati da chi
// chiama.
func ScriviGauge(w io.Writer, nome, help string, etichette []string, campioni []Campione) error {
	return scriviCampioni(w, "gauge", nome, help, etichette, campioni)
}

func scriviCampioni(w io.Writer, tipo, nome, help string, etichette []string, campioni []Campione) error {
	f := famiglia{nome: nome, help: help, etichette: etichette}
	if err := f.intestazione(w, tipo); err != nil {
		return err
	}
	for _, c := range campioni {
		f.controlla(c.Valori)
		if _, err := fmt.Fprintf(w, "%s%s %s\n", nome, f.etichetteTesto(c.Valori), numero(c.Valore)); err != nil {
			return err
		}
	}
	return nil
}
