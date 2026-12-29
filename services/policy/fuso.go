package policy

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// formaFuso è la forma di un nome IANA: parti che cominciano con una
// maiuscola, separate da una sola "/". Esclude minuscole, "./", "//" e
// "/" in fondo, che macOS (filesystem senza maiuscole e minuscole) carica
// ma Linux no: una riga salvata da una macchina non si rileggerebbe
// sull'altra.
var formaFuso = regexp.MustCompile(`^[A-Z][A-Za-z0-9_+\-]*(/[A-Z][A-Za-z0-9_+\-]*)*$`)

// fusiEquivoci sono nomi che i dati IANA hanno ma che non dicono quello
// che sembrano: Factory e posixrules non sono fusi di un luogo.
var fusiEquivoci = map[string]bool{"Factory": true, "posixrules": true}

// leggiFuso carica un fuso IANA. time.LoadLocation accetta anche "Local",
// percorsi e, su macOS, nomi scritti in un altro modo: si ammettono solo
// nomi nella forma canonica, che il fuso caricato ripete uguale. Si
// rifiutano anche i nomi che ingannano: Etc/GMT+N (il segno POSIX è
// invertito: Etc/GMT+1 è UTC-1), Factory, posixrules e le abbreviazioni
// senza "/" (EST, CET, GMT0, MST7MDT...), che hanno un offset fisso o
// regole che non sono quelle di un luogo. UTC si ammette.
func leggiFuso(s string) (*time.Location, error) {
	if s == "UTC" {
		return time.UTC, nil
	}
	if len(s) > maxFuso || s == "Local" || !formaFuso.MatchString(s) {
		return nil, fmt.Errorf("fuso %q non valido: atteso un nome IANA come Europe/Rome o UTC, con le maiuscole", s)
	}
	if fusiEquivoci[s] || !strings.Contains(s, "/") {
		return nil, fmt.Errorf("fuso %q non ammesso: è un'abbreviazione o un fuso fisso, non un luogo; scrivi il nome IANA del luogo, come Europe/Rome o America/New_York, o UTC", s)
	}
	if strings.HasPrefix(s, "Etc/GMT+") || strings.HasPrefix(s, "Etc/GMT-") {
		return nil, fmt.Errorf("fuso %q non ammesso: in Etc/GMT±N il segno è invertito (Etc/GMT+1 è UTC-1); scrivi il nome IANA del luogo, come Europe/Rome, o UTC", s)
	}
	loc, err := time.LoadLocation(s)
	if err != nil {
		return nil, fmt.Errorf("fuso %q sconosciuto: atteso un nome IANA come Europe/Rome o UTC", s)
	}
	if loc.String() != s || !nomeFusoEsatto(s) {
		return nil, fmt.Errorf("fuso %q non valido: atteso il nome IANA esatto, come Europe/Rome o UTC", s)
	}
	return loc, nil
}

// Il nome esatto del fuso.
//
// time.LoadLocation cerca il file del fuso, nell'ordine, in $ZONEINFO, nelle
// cartelle del sistema (/usr/share/zoneinfo e le altre di Unix), nello
// zoneinfo.zip di GOROOT e nei dati incorporati con time/tzdata, e il fuso
// caricato ripete il nome com'è scritto. Su un filesystem che non distingue
// maiuscole e minuscole (macOS, Windows) "Europe/ROME" o "America/New_york"
// trovano il file di Europe/Rome e America/New_York e passano il controllo
// di loc.String(); su Linux no: una regola salvata da una macchina non si
// rileggerebbe sull'altra. nomeFusoEsatto rifà la ricerca distinguendo le
// maiuscole: elenca le voci delle cartelle (os.ReadDir le dà come sono
// scritte su disco) e del zip (i nomi delle voci), invece di aprire il file
// per nome. Il nome va se una fonte lo ha esatto; non va se una fonte ha
// solo un nome che differisce per le maiuscole (è quello che LoadLocation
// ha caricato); se nessuna fonte leggibile lo ha in nessuna forma, il fuso
// è venuto dai dati incorporati, che si cercano per nome esatto, e va.
// Le fonti che non si leggono si saltano. Resta un caso, raro: una
// cartella dei fusi che si attraversa ma non si elenca (permesso x senza r)
// su un filesystem che ignora le maiuscole; lì vale il controllo di prima.

// fontiFusi elenca le fonti dei dati dei fusi, come le cerca time; i test
// la sostituiscono.
var fontiFusi = func() []string {
	var out []string
	if z := os.Getenv("ZONEINFO"); z != "" {
		out = append(out, z)
	}
	if runtime.GOOS != "windows" {
		out = append(out, "/usr/share/zoneinfo/", "/usr/share/lib/zoneinfo/", "/usr/lib/locale/TZ/", "/etc/zoneinfo/")
	}
	// runtime.GOROOT è deprecato, ma è dove time cerca zoneinfo.zip.
	return append(out, filepath.Join(runtime.GOROOT(), "lib", "time", "zoneinfo.zip"))
}

// fusiEsatti ricorda i nomi che nomeFusoEsatto ha ammesso: le regole si
// rileggono spesso (quelle delle variabili d'ambiente a ogni nodo), le
// cartelle dei fusi no. Si ricordano solo i nomi ammessi, che sono al più
// quelli dei dati IANA, così la mappa non cresce con i nomi sbagliati; uno
// rifiutato si ricontrolla ogni volta, ma è un errore di configurazione che
// la regola non passa.
var fusiEsatti sync.Map

// nomeFusoEsatto dice se il nome s c'è con quelle maiuscole nei dati dei
// fusi (vedi sopra).
func nomeFusoEsatto(s string) bool {
	if _, ok := fusiEsatti.Load(s); ok {
		return true
	}
	esatto, piegato := false, false
	for _, f := range fontiFusi() {
		e, p := cercaFuso(f, s)
		if e {
			esatto = true
			break
		}
		piegato = piegato || p
	}
	ok := esatto || !piegato
	if ok {
		fusiEsatti.Store(s, true)
	}
	return ok
}

// cercaFuso cerca s nella fonte f, una cartella o un file zip: esatto se
// c'è scritto così, piegato se c'è solo scritto con altre maiuscole.
func cercaFuso(f, s string) (esatto, piegato bool) {
	st, err := os.Stat(f)
	if err != nil {
		return false, false
	}
	if !st.IsDir() {
		return cercaFusoNelZip(f, s)
	}
	dir, esatto := f, true
	for _, parte := range strings.Split(s, "/") {
		voci, err := os.ReadDir(dir)
		if err != nil {
			return false, false
		}
		trovata := ""
		for _, v := range voci {
			if v.Name() == parte {
				trovata = parte
				break
			}
			if trovata == "" && strings.EqualFold(v.Name(), parte) {
				trovata = v.Name()
			}
		}
		if trovata == "" {
			return false, false
		}
		esatto = esatto && trovata == parte
		dir = filepath.Join(dir, trovata)
	}
	return esatto, !esatto
}

// cercaFusoNelZip è cercaFuso per un file zip come zoneinfo.zip, i cui nomi
// sono i percorsi dei fusi.
func cercaFusoNelZip(f, s string) (esatto, piegato bool) {
	z, err := zip.OpenReader(f)
	if err != nil {
		return false, false
	}
	defer z.Close()
	for _, v := range z.File {
		if v.Name == s {
			return true, false
		}
		piegato = piegato || strings.EqualFold(v.Name, s)
	}
	return false, piegato
}
