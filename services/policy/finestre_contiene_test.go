package policy

import (
	"testing"
	"time"

	// I test non dipendono dai fusi installati sulla macchina.
	_ "time/tzdata"
)

func TestFinestraContiene(t *testing.T) {
	roma, _ := time.LoadLocation("Europe/Rome")
	ny, _ := time.LoadLocation("America/New_York")
	lavoro := finestra(t, "lun-ven 08:00-19:00 Europe/Rome")
	notte := finestra(t, "ven 22:00-06:00 UTC")
	casi := []struct {
		f      Finestra
		quando time.Time
		dentro bool
	}{
		// Lunedì 30 novembre 2026, ora solare (UTC+1).
		{lavoro, time.Date(2026, 11, 30, 8, 0, 0, 0, roma), true},
		{lavoro, time.Date(2026, 11, 30, 7, 59, 59, 0, roma), false},
		{lavoro, time.Date(2026, 11, 30, 18, 59, 0, 0, roma), true},
		{lavoro, time.Date(2026, 11, 30, 19, 0, 0, 0, roma), false},
		// Lo stesso istante in un altro fuso: conta l'orologio di Roma.
		{lavoro, time.Date(2026, 11, 30, 7, 30, 0, 0, time.UTC), true},
		{lavoro, time.Date(2026, 11, 30, 6, 30, 0, 0, time.UTC), false},
		{lavoro, time.Date(2026, 11, 30, 2, 30, 0, 0, ny), true},
		// D'estate Roma è UTC+2.
		{lavoro, time.Date(2026, 7, 6, 6, 30, 0, 0, time.UTC), true},
		{lavoro, time.Date(2026, 7, 6, 17, 30, 0, 0, time.UTC), false},
		// Sabato e domenica fuori.
		{lavoro, time.Date(2026, 12, 5, 10, 0, 0, 0, roma), false},
		{lavoro, time.Date(2026, 12, 6, 10, 0, 0, 0, roma), false},
		// Le 16 di lunedì a Tokyo sono le 8 di lunedì a Roma: decide il
		// fuso della finestra, non quello dell'istante.
		{lavoro, time.Date(2026, 11, 30, 16, 0, 0, 0, mustLoc(t, "Asia/Tokyo")), true},

		// A cavallo della mezzanotte: il giorno è quello di inizio.
		{notte, time.Date(2026, 12, 4, 22, 0, 0, 0, time.UTC), true},
		{notte, time.Date(2026, 12, 4, 23, 59, 0, 0, time.UTC), true},
		{notte, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), true},
		{notte, time.Date(2026, 12, 5, 5, 59, 0, 0, time.UTC), true},
		{notte, time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC), false},
		{notte, time.Date(2026, 12, 5, 22, 30, 0, 0, time.UTC), false},
		{notte, time.Date(2026, 12, 4, 21, 59, 0, 0, time.UTC), false},
		// Venerdì mattina è la coda di giovedì, che non è un giorno di
		// inizio.
		{notte, time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC), false},
		{notte, time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC), false},

		// Una finestra a vuoto (valore zero) non contiene nulla.
		{Finestra{}, time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC), false},
	}
	for k, c := range casi {
		if got := c.f.Contiene(c.quando); got != c.dentro {
			t.Fatalf("caso %d: %s a %s: %v, atteso %v", k, c.f, c.quando, got, c.dentro)
		}
	}
}

// TestFinestraCambiDOra: in Europe/Rome l'ora legale comincia domenica 29
// marzo 2026 alle 02:00 (si salta alle 03:00) e finisce domenica 25 ottobre
// alle 03:00 (si torna alle 02:00). Le ore che non esistono non ci sono, le
// ore doppie valgono due volte.
func TestFinestraCambiDOra(t *testing.T) {
	roma := mustLoc(t, "Europe/Rome")
	// Dalle 22 UTC di sabato alle 22 UTC di domenica: tutta la domenica di
	// Roma in tutti e due i casi, con margine.
	marzo := time.Date(2026, 3, 28, 20, 0, 0, 0, time.UTC)
	ottobre := time.Date(2026, 10, 24, 20, 0, 0, 0, time.UTC)
	giorno := 30 * time.Hour
	casi := []struct {
		finestra string
		da       time.Time
		minuti   int
	}{
		{"dom 00:00-24:00 Europe/Rome", marzo, 23 * 60},
		{"dom 02:00-02:30 Europe/Rome", marzo, 0},
		{"dom 02:00-03:00 Europe/Rome", marzo, 0},
		{"dom 02:30-03:30 Europe/Rome", marzo, 30},
		{"dom 01:00-04:00 Europe/Rome", marzo, 2 * 60},
		{"sab 23:00-03:00 Europe/Rome", marzo, 3 * 60},
		{"dom 00:00-24:00 Europe/Rome", ottobre, 25 * 60},
		{"dom 02:00-03:00 Europe/Rome", ottobre, 2 * 60},
		{"dom 02:30-02:45 Europe/Rome", ottobre, 30},
		{"dom 01:00-04:00 Europe/Rome", ottobre, 4 * 60},
		{"sab 23:00-03:00 Europe/Rome", ottobre, 5 * 60},
		// In UTC non cambia niente.
		{"dom 00:00-24:00 UTC", marzo, 24 * 60},
		{"dom 00:00-24:00 UTC", ottobre, 24 * 60},
	}
	for _, c := range casi {
		if got := minutiDentro(finestra(t, c.finestra), c.da, giorno); got != c.minuti {
			t.Fatalf("%s dal %s: %d minuti, attesi %d", c.finestra, c.da, got, c.minuti)
		}
	}
	// I due istanti delle 02:30 del 25 ottobre (CEST e poi CET) sono tutti e
	// due dentro.
	f := finestra(t, "dom 02:00-03:00 Europe/Rome")
	prima := time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC)
	dopo := time.Date(2026, 10, 25, 1, 30, 0, 0, time.UTC)
	if prima.In(roma).Format("15:04") != "02:30" || dopo.In(roma).Format("15:04") != "02:30" {
		t.Fatalf("dati dei fusi inattesi: %s, %s", prima.In(roma), dopo.In(roma))
	}
	if !f.Contiene(prima) || !f.Contiene(dopo) {
		t.Fatal("le due 02:30 del 25 ottobre devono essere dentro")
	}
}
