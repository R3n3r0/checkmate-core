package main

import (
	"strings"
)

// Modifica e' una riga del file da cambiare: Prima e' il testo attuale
// (senza il carattere di a capo), Dopo quello nuovo. In apply ogni Prima deve
// ritrovarsi identica alla stessa riga, o la PR non si apre.
type Modifica struct {
	Riga  int    `json:"line"`
	Prima string `json:"before"`
	Dopo  string `json:"after"`
}

// righe divide il contenuto in righe: un "\r" finale resta nella riga, e
// unisci ricompone lo stesso file.
func righe(b []byte) []string { return strings.Split(string(b), "\n") }

func unisci(r []string) []byte { return []byte(strings.Join(r, "\n")) }

// --- manifest ---

// ecosistemaManifest dice di che ecosistema OSV e' un manifest, dal nome.
func ecosistemaManifest(p string) string {
	b := strings.ToLower(nomeBase(p))
	switch {
	case b == "go.mod":
		return "Go"
	case b == "package.json":
		return "npm"
	case b == "pom.xml":
		return "Maven"
	case strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt"):
		return "PyPI"
	}
	return ""
}

// Bump e' il risultato della ricerca di un pacchetto in un manifest.
type Bump struct {
	Attuale  string
	Modifica []Modifica
	// Motivo spiega perche' il pacchetto non si puo' aggiornare qui (vuoto
	// se c'e' una modifica, o se il pacchetto non c'e').
	Motivo string
	// Trovato dice se il pacchetto compare nel manifest.
	Trovato bool
}

// TrovaDipendenza cerca il pacchetto nel manifest e ne ritorna la versione
// attuale e le righe che la contengono.
func TrovaDipendenza(eco, file string, contenuto []byte, nome string) Bump {
	switch eco {
	case "Go":
		return trovaGoMod(file, contenuto, nome)
	case "npm":
		return trovaPackageJSON(contenuto, nome)
	case "PyPI":
		return trovaRequisiti(contenuto, nome)
	case "Maven":
		return trovaPom(contenuto, nome)
	}
	return Bump{}
}

// ApplicaBump porta le righe trovate alla versione bersaglio.
func ApplicaBump(eco string, b Bump, bersaglio string) []Modifica {
	var out []Modifica
	nuova := bersaglio
	vecchia := b.Attuale
	if eco == "Go" {
		nuova, vecchia = "v"+strings.TrimPrefix(bersaglio, "v"), "v"+strings.TrimPrefix(b.Attuale, "v")
	}
	for _, m := range b.Modifica {
		i := strings.Index(m.Prima, vecchia)
		if i < 0 {
			continue
		}
		out = append(out, Modifica{Riga: m.Riga, Prima: m.Prima, Dopo: m.Prima[:i] + nuova + m.Prima[i+len(vecchia):]})
	}
	return out
}

func troncaTesto(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
