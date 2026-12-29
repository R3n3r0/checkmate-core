package policy

// Le finestre temporali delle regole (docs/DESIGN-POLICY.md §6, passo 7;
// caso 29 di docs/CASI-D-USO.md): una regola con Finestre si applica solo
// quando l'ora della decisione cade in almeno una di esse (o, con
// FuoriFinestre, in nessuna).
//
// La sintassi di una finestra è "<giorni> HH:MM-HH:MM <fuso IANA>":
//
//   - giorni: "*" (tutti), un giorno ("lun"), un intervallo ("lun-ven",
//     anche a cavallo della domenica: "ven-lun") o un elenco separato da
//     virgole ("sab,dom", "lun-mer,ven"), con i nomi italiani lun mar mer
//     gio ven sab dom o quelli inglesi mon tue wed thu fri sat sun, senza
//     badare alle maiuscole;
//   - orario: inizio e fine in ore e minuti a due cifre, la fine esclusa;
//     "24:00" vale solo come fine (fino a mezzanotte). Se la fine viene
//     prima dell'inizio ("22:00-06:00") la finestra attraversa la
//     mezzanotte e il giorno che conta è quello di inizio: "ven
//     22:00-06:00" va dal venerdì alle 22 al sabato alle 6. Inizio e fine
//     uguali non sono una finestra;
//   - fuso: obbligatorio, un nome IANA ("Europe/Rome", "UTC") scritto
//     esattamente, con le maiuscole. Senza fuso la finestra dipenderebbe
//     da quello della macchina, che in un container è quasi sempre UTC;
//     "Local" per lo stesso motivo non si accetta. Non si accettano
//     nemmeno Etc/GMT±N (segno invertito), Factory, posixrules e le
//     abbreviazioni senza "/" come EST, CET o GMT0, tranne UTC: si scrive
//     il nome del luogo.
//
// L'orario si confronta con l'ora che segna l'orologio del fuso in
// quell'istante (time.Time.In). Ai cambi d'ora vuol dire che:
//
//   - le ore che non esistono (in Europe/Rome l'ultima domenica di marzo
//     dalle 02:00 alle 02:59) non ci sono: "02:30-03:30" quel giorno copre
//     solo dalle 03:00 alle 03:30, e "02:00-02:30" niente;
//   - le ore doppie (l'ultima domenica di ottobre dalle 02:00 alle 02:59)
//     valgono tutte e due le volte: "02:00-03:00" quel giorno dura due ore.
//
// Una finestra quindi non ha una durata fissa, ma un istante è dentro o
// fuori in un modo solo, qualunque sia il fuso della macchina.

import (
	"fmt"
	"strings"
	"time"
)

// MaxTestoFinestra è la lunghezza massima del testo di una finestra.
const MaxTestoFinestra = 100

// maxFuso è la lunghezza massima del nome del fuso.
const maxFuso = 64

// minutiGiorno sono i minuti di un giorno: "24:00" come fine.
const minutiGiorno = 24 * 60

// Finestra è una finestra temporale già letta da ParseFinestra.
type Finestra struct {
	// giorni dice per ogni time.Weekday se la finestra comincia quel giorno.
	giorni [7]bool
	// inizio e fine sono minuti dalla mezzanotte; fine < inizio attraversa
	// la mezzanotte, fine == minutiGiorno arriva a mezzanotte.
	inizio, fine int
	luogo        *time.Location
	fuso         string
}

// giorniItaliani e giorniInglesi sono i nomi dei giorni per time.Weekday
// (domenica 0).
var (
	giorniItaliani = [7]string{"dom", "lun", "mar", "mer", "gio", "ven", "sab"}
	giorniInglesi  = [7]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
)

// ParseFinestra legge una finestra nella sintassi del package. L'errore dice
// cosa non va, con il testo tagliato, senza la parola "finestra" davanti:
// chi chiama la aggiunge.
func ParseFinestra(s string) (Finestra, error) {
	var f Finestra
	s = strings.TrimSpace(s)
	if len(s) > MaxTestoFinestra {
		return f, fmt.Errorf("al massimo %d caratteri", MaxTestoFinestra)
	}
	parti := strings.Fields(s)
	if len(parti) != 3 {
		return f, fmt.Errorf("%q: attesa \"<giorni> HH:MM-HH:MM <fuso>\", per esempio \"lun-ven 08:00-19:00 Europe/Rome\"", s)
	}
	var err error
	if f.giorni, err = leggiGiorni(parti[0]); err != nil {
		return f, fmt.Errorf("%q: %v", s, err)
	}
	da, a, ok := strings.Cut(parti[1], "-")
	if !ok {
		return f, fmt.Errorf("%q: orario %q non valido: atteso HH:MM-HH:MM", s, parti[1])
	}
	if f.inizio, err = leggiOra(da, false); err != nil {
		return f, fmt.Errorf("%q: %v", s, err)
	}
	if f.fine, err = leggiOra(a, true); err != nil {
		return f, fmt.Errorf("%q: %v", s, err)
	}
	if f.inizio == f.fine {
		return f, fmt.Errorf("%q: inizio e fine coincidono: per il giorno intero scrivi 00:00-24:00", s)
	}
	if f.luogo, err = leggiFuso(parti[2]); err != nil {
		return f, fmt.Errorf("%q: %v", s, err)
	}
	f.fuso = f.luogo.String()
	return f, nil
}

// leggiGiorni legge l'elenco dei giorni.
func leggiGiorni(s string) ([7]bool, error) {
	var g [7]bool
	if s == "*" {
		for k := range g {
			g[k] = true
		}
		return g, nil
	}
	for _, voce := range strings.Split(s, ",") {
		da, a, intervallo := strings.Cut(voce, "-")
		i, ok := giorno(da)
		if !ok {
			return g, fmt.Errorf("giorno %q non valido: lun mar mer gio ven sab dom (o mon..sun), un intervallo lun-ven, un elenco sab,dom o *", da)
		}
		j := i
		if intervallo {
			if j, ok = giorno(a); !ok {
				return g, fmt.Errorf("giorno %q non valido: lun mar mer gio ven sab dom (o mon..sun), un intervallo lun-ven, un elenco sab,dom o *", a)
			}
		}
		// Un intervallo può passare la domenica: ven-lun.
		for k := i; ; k = (k + 1) % 7 {
			g[k] = true
			if k == j {
				break
			}
		}
	}
	return g, nil
}

// giorno legge il nome di un giorno, italiano o inglese.
func giorno(s string) (int, bool) {
	s = strings.ToLower(s)
	for k := range giorniItaliani {
		if s == giorniItaliani[k] || s == giorniInglesi[k] {
			return k, true
		}
	}
	return 0, false
}

// leggiOra legge HH:MM in minuti dalla mezzanotte; "24:00" solo se fine.
func leggiOra(s string, fine bool) (int, error) {
	if len(s) != 5 || s[2] != ':' || !cifre(s[:2]) || !cifre(s[3:]) {
		return 0, fmt.Errorf("ora %q non valida: attesa HH:MM, a due cifre", s)
	}
	h := int(s[0]-'0')*10 + int(s[1]-'0')
	m := int(s[3]-'0')*10 + int(s[4]-'0')
	if fine && h == 24 && m == 0 {
		return minutiGiorno, nil
	}
	if h > 23 || m > 59 {
		return 0, fmt.Errorf("ora %q non valida: da 00:00 a 23:59 (24:00 solo come fine)", s)
	}
	return h*60 + m, nil
}

func cifre(s string) bool {
	for k := 0; k < len(s); k++ {
		if s[k] < '0' || s[k] > '9' {
			return false
		}
	}
	return true
}
