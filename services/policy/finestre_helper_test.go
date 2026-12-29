package policy

import (
	"testing"
	"time"

	// I test non dipendono dai fusi installati sulla macchina.
	_ "time/tzdata"
)

func finestra(t *testing.T, s string) Finestra {
	t.Helper()
	f, err := ParseFinestra(s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mustLoc(t *testing.T, nome string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(nome)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// minutiDentro conta i minuti del giorno UTC [da, da+durata) che la finestra
// contiene, un istante al minuto.
func minutiDentro(f Finestra, da time.Time, durata time.Duration) int {
	n := 0
	for t := da; t.Before(da.Add(durata)); t = t.Add(time.Minute) {
		if f.Contiene(t) {
			n++
		}
	}
	return n
}

func regolaConFinestre(t *testing.T, fuori bool, testi ...string) Regola {
	t.Helper()
	r := Regola{ID: "db:7", Nome: "niente-invasivi-in-orario", Team: "*", Origine: OrigineDB, Effetti: []string{"intrusive"}, Esito: EsitoNega, FuoriFinestre: fuori}
	for _, s := range testi {
		r.Finestre = append(r.Finestre, finestra(t, s))
	}
	return r
}
