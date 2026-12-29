package policy

import (
	"fmt"
	"strings"
	"time"
)

// Contiene dice se l'istante t cade nella finestra, con l'ora che segna
// l'orologio del suo fuso.
func (f Finestra) Contiene(t time.Time) bool {
	if f.luogo == nil {
		return false
	}
	l := t.In(f.luogo)
	m := l.Hour()*60 + l.Minute()
	oggi := int(l.Weekday())
	if f.inizio < f.fine {
		return f.giorni[oggi] && m >= f.inizio && m < f.fine
	}
	// A cavallo della mezzanotte: la sera del giorno di inizio, o la
	// mattina dopo un giorno di inizio.
	ieri := (oggi + 6) % 7
	return (f.giorni[oggi] && m >= f.inizio) || (f.giorni[ieri] && m < f.fine)
}

// String è il testo canonico della finestra: i giorni in italiano da lunedì
// a domenica ("*" se tutti; tre o più giorni di fila come intervallo),
// l'orario e il nome del fuso. ParseFinestra lo rilegge uguale.
func (f Finestra) String() string {
	return f.testoGiorni() + " " + ora(f.inizio) + "-" + ora(f.fine) + " " + f.fuso
}

func ora(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// testoGiorni scrive i giorni da lunedì a domenica.
func (f Finestra) testoGiorni() string {
	ordine := [7]int{1, 2, 3, 4, 5, 6, 0}
	tutti := true
	for _, g := range f.giorni {
		tutti = tutti && g
	}
	if tutti {
		return "*"
	}
	var voci []string
	for k := 0; k < 7; {
		if !f.giorni[ordine[k]] {
			k++
			continue
		}
		j := k
		for j+1 < 7 && f.giorni[ordine[j+1]] {
			j++
		}
		switch {
		case j-k >= 2:
			voci = append(voci, giorniItaliani[ordine[k]]+"-"+giorniItaliani[ordine[j]])
		default:
			for x := k; x <= j; x++ {
				voci = append(voci, giorniItaliani[ordine[x]])
			}
		}
		k = j + 1
	}
	return strings.Join(voci, ",")
}

// DentroUna dice quale finestra di fs contiene t, false se nessuna.
func DentroUna(fs []Finestra, t time.Time) (Finestra, bool) {
	for _, f := range fs {
		if f.Contiene(t) {
			return f, true
		}
	}
	return Finestra{}, false
}

// testoFinestre elenca le finestre per il motivo, separate da "; ".
func testoFinestre(fs []Finestra) string {
	voci := make([]string, len(fs))
	for k, f := range fs {
		voci[k] = f.String()
	}
	return strings.Join(voci, "; ")
}
