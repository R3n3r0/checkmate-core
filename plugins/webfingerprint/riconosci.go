package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/webmatch"
)

// Confidenza per fonte: una versione dichiarata in un header o nell'intestazione
// del bundle e' quasi certa, un nome di file o un hash della favicon molto meno.
const (
	confHeader    = 90
	confMeta      = 90
	confContenuto = 90
	confHTML      = 70
	confScript    = 60
	confCookie    = 60
	confFavicon   = 50
	confImplicata = 40
	bonusVersione = 10
)

// Rilevata e' una tecnologia riconosciuta.
type Rilevata struct {
	Nome       string   `json:"name"`
	Etichetta  string   `json:"label"`
	Versione   string   `json:"version,omitempty"`
	Categorie  []string `json:"categories"`
	Confidenza int      `json:"confidence"`
	Fonti      []string `json:"sources"`
	CPE        string   `json:"cpe,omitempty"`
	EOL        string   `json:"eol_product,omitempty"`
	// fonteVersione e' la confidenza della fonte da cui viene la versione.
	confVersione int
}

// Segnali sono i dati di una risposta su cui girano le firme.
type Segnali struct {
	Header  http.Header
	Cookie  []string // solo i nomi
	HTML    string
	Meta    map[string][]string
	Script  []string // URL degli script
	Bundle  []string // inizio del contenuto degli script scaricati
	Favicon []int32
}

// Riconosci applica la tabella ai segnali.
func (t *tabella) Riconosci(s Segnali) []Rilevata {
	trovate := map[string]*Rilevata{}
	segna := func(f *firmaCompilata, fonte string, conf int, versione string) {
		r := trovate[f.Nome]
		if r == nil {
			r = &Rilevata{Nome: f.Nome, Etichetta: f.Etichetta, Categorie: f.Categorie, CPE: f.CPE, EOL: f.EOL}
			trovate[f.Nome] = r
		}
		if !contiene(r.Fonti, fonte) && len(r.Fonti) < 10 {
			r.Fonti = append(r.Fonti, fonte)
		}
		if versione != "" && conf >= r.confVersione {
			r.Versione, r.confVersione = versione, conf
			conf += bonusVersione
		}
		if conf > 100 {
			conf = 100
		}
		if conf > r.Confidenza {
			r.Confidenza = conf
		}
	}
	for _, f := range t.Firme {
		for nome, re := range f.header {
			valori := s.Header.Values(nome)
			if len(valori) == 0 {
				continue
			}
			if re == nil {
				segna(f, "header:"+nome, confHeader, "")
				continue
			}
			for _, v := range valori {
				if m := re.FindStringSubmatch(v); m != nil {
					segna(f, "header:"+nome, confHeader, webmatch.Versione(m))
					break
				}
			}
		}
		for prefisso := range f.cookie {
			for _, n := range s.Cookie {
				if strings.HasPrefix(n, prefisso) {
					segna(f, "cookie:"+prefisso, confCookie, "")
					break
				}
			}
		}
		for nome, re := range f.meta {
			for _, v := range s.Meta[nome] {
				if re == nil {
					segna(f, "meta:"+nome, confMeta, "")
					break
				}
				if m := re.FindStringSubmatch(v); m != nil {
					segna(f, "meta:"+nome, confMeta, webmatch.Versione(m))
					break
				}
			}
		}
		for _, re := range f.html {
			if m := re.FindStringSubmatch(s.HTML); m != nil {
				segna(f, "html", confHTML, webmatch.Versione(m))
			}
		}
		for _, re := range f.script {
			for _, src := range s.Script {
				if m := re.FindStringSubmatch(src); m != nil {
					segna(f, "script", confScript, webmatch.Versione(m))
					break
				}
			}
		}
		for _, re := range f.contenut {
			for _, b := range s.Bundle {
				if m := re.FindStringSubmatch(b); m != nil {
					segna(f, "script-content", confContenuto, webmatch.Versione(m))
					break
				}
			}
		}
		for _, h := range f.Favicon {
			for _, fh := range s.Favicon {
				if h == fh {
					segna(f, "favicon", confFavicon, "")
				}
			}
		}
	}
	// Le implicazioni si propagano (next.js -> react, nodejs), senza
	// versione: Next.js non dice quale React usa.
	for cambiato := true; cambiato; {
		cambiato = false
		nomi := make([]string, 0, len(trovate))
		for n := range trovate {
			nomi = append(nomi, n)
		}
		sort.Strings(nomi)
		for _, n := range nomi {
			for _, i := range t.perNome[n].Implica {
				if trovate[i] == nil {
					segna(t.perNome[i], "implied:"+n, confImplicata, "")
					cambiato = true
				}
			}
		}
	}
	out := make([]Rilevata, 0, len(trovate))
	for _, r := range trovate {
		sort.Strings(r.Fonti)
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Nome < out[j].Nome })
	return out
}

// CPE23 ritorna il CPE 2.3 della tecnologia, con la versione se nota.
func (r Rilevata) CPE23() string {
	if r.CPE == "" {
		return ""
	}
	v := "*"
	if r.Versione != "" {
		v = r.Versione
	}
	vp := strings.SplitN(r.CPE, ":", 2)
	return fmt.Sprintf("cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*", vp[0], vp[1], v)
}
