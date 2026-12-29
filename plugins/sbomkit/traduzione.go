package sbomkit

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Pacchetto e' una riga dell'inventario, nella forma letta da osv-lookup.
type Pacchetto struct {
	Nome       string
	Versione   string
	Ecosistema string
	Purl       string
	// Binario e' il nome del pacchetto binario quando Nome e' il sorgente
	// (qualificatore upstream dei purl deb e apk).
	Binario string
}

// DaPurl traduce un purl nel pacchetto OSV, o dice perche' non si puo'.
func DaPurl(s string) (Pacchetto, error) {
	p, err := LeggiPurl(s)
	if err != nil {
		return Pacchetto{}, err
	}
	out := Pacchetto{Nome: p.Nome, Versione: p.Versione, Purl: s}
	switch p.Tipo {
	case "npm", "golang", "composer", "swift", "githubactions":
		if p.Namespace != "" {
			out.Nome = p.Namespace + "/" + p.Nome
		}
	case "maven":
		if p.Namespace == "" {
			return Pacchetto{}, fmt.Errorf("purl maven senza groupId")
		}
		out.Nome = p.Namespace + ":" + p.Nome
	case "deb", "apk":
		// Gli advisory di Debian, Ubuntu e Alpine sono per pacchetto
		// sorgente: syft lo indica in upstream ("openssl" o
		// "openssl@3.0.11-1"). La versione resta quella installata.
		if up := strings.TrimSpace(p.Qualifiers["upstream"]); up != "" {
			nome, _, _ := strings.Cut(up, "@")
			if nome = strings.TrimSpace(nome); nome != "" && nome != p.Nome {
				out.Binario = p.Nome
				out.Nome = nome
			}
		}
	}
	if eco, ok := ecosistemiPurl[p.Tipo]; ok {
		out.Ecosistema = eco
	} else {
		out.Ecosistema = ecosistemaDistro(p)
	}
	if out.Ecosistema == "" {
		return Pacchetto{}, fmt.Errorf("tipo di purl %q senza ecosistema OSV", Tronca(p.Tipo+"/"+p.Namespace, 40))
	}
	return out, nil
}

var ecosistemaValido = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.:_ -]{0,63}$`)

// EcosistemaValido dice se s ha la forma di un ecosistema OSV.
func EcosistemaValido(s string) bool { return ecosistemaValido.MatchString(s) }

// Traduci converte i componenti in pacchetti OSV, senza doppioni, e dice
// quali ha saltato e perche'. ecoRipiego e' l'ecosistema dei componenti
// senza purl ("" = saltati).
func Traduci(cc []Componente, ecoRipiego string) ([]Pacchetto, []string) {
	var out []Pacchetto
	var saltati []string
	visti := map[string]bool{}
	for _, c := range cc {
		etichetta := Tronca(c.Nome, 80)
		if etichetta == "" {
			etichetta = Tronca(c.Purl, 80)
		}
		var p Pacchetto
		if c.Purl != "" {
			var err error
			p, err = DaPurl(c.Purl)
			if err != nil {
				saltati = append(saltati, etichetta+": "+err.Error())
				continue
			}
			if p.Versione == "" {
				p.Versione = c.Versione
			}
		} else {
			if ecoRipiego == "" {
				saltati = append(saltati, etichetta+": senza purl (indica ecosystem in configurazione)")
				continue
			}
			p = Pacchetto{Nome: c.Nome, Versione: c.Versione, Ecosistema: ecoRipiego}
		}
		p.Nome, p.Versione = strings.TrimSpace(p.Nome), strings.TrimSpace(p.Versione)
		// Il database Go di OSV ha le versioni senza la "v" iniziale.
		if p.Ecosistema == "Go" {
			p.Versione = strings.TrimPrefix(p.Versione, "v")
		}
		switch {
		case p.Nome == "" || len(p.Nome) > MaxNome:
			saltati = append(saltati, etichetta+": nome mancante o troppo lungo")
			continue
		case p.Versione == "" || len(p.Versione) > MaxVersione:
			saltati = append(saltati, etichetta+": versione mancante o troppo lunga")
			continue
		case !ecosistemaValido.MatchString(p.Ecosistema):
			saltati = append(saltati, etichetta+": ecosistema non valido")
			continue
		case strings.ContainsFunc(p.Nome+p.Versione, unicode.IsControl):
			saltati = append(saltati, etichetta+": caratteri di controllo")
			continue
		}
		k := p.Ecosistema + "\x00" + p.Nome + "\x00" + p.Versione
		if visti[k] {
			continue
		}
		visti[k] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Ecosistema != out[j].Ecosistema {
			return out[i].Ecosistema < out[j].Ecosistema
		}
		return out[i].Nome < out[j].Nome
	})
	return out, saltati
}

// Righe e' l'uscita packages nella forma di package-inventory e
// sbom-import: osv-lookup prende name, version ed ecosystem.
func Righe(pacchetti []Pacchetto) ([]map[string]any, map[string]int) {
	righe := make([]map[string]any, 0, len(pacchetti))
	perEcosistema := map[string]int{}
	for _, p := range pacchetti {
		r := map[string]any{"name": p.Nome, "version": p.Versione, "ecosystem": p.Ecosistema}
		if p.Purl != "" {
			r["purl"] = p.Purl
		}
		if p.Binario != "" {
			r["binary"] = p.Binario
		}
		righe = append(righe, r)
		perEcosistema[p.Ecosistema]++
	}
	return righe, perEcosistema
}
