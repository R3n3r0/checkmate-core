package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// La tabella delle firme e' scritta per checkmate e incorporata nel plugin.
// Non usa i dati di Wappalyzer/webappanalyzer (GPL-3.0) ne' wappalyzergo, che
// li incorpora: un binario con quei dati dentro ricadrebbe nella GPL. Le
// regole guardano header, cookie (solo il nome), meta, HTML, nomi degli
// script, l'intestazione dei bundle e l'mmh3 della favicon; il primo gruppo
// di un'espressione, se c'e', e' la versione.
//
//go:embed firme.json
var firmeJSON []byte

// Firma e' una tecnologia della tabella.
type Firma struct {
	Etichetta string   `json:"label"`
	Categorie []string `json:"categories"`
	// CPE e' "vendor:product" del dizionario NVD, vuoto se incerto: un
	// CPE sbagliato produce le CVE di un altro prodotto.
	CPE string `json:"cpe,omitempty"`
	// EOL e' lo slug di endoflife.date.
	EOL             string            `json:"eol,omitempty"`
	Header          map[string]string `json:"headers,omitempty"`
	Cookie          map[string]string `json:"cookies,omitempty"`
	HTML            []string          `json:"html,omitempty"`
	Meta            map[string]string `json:"meta,omitempty"`
	Script          []string          `json:"scripts,omitempty"`
	ContenutoScript []string          `json:"script_content,omitempty"`
	Favicon         []int32           `json:"favicon,omitempty"`
	Implica         []string          `json:"implies,omitempty"`
}

type firmaCompilata struct {
	Nome string
	Firma
	header   map[string]*regexp.Regexp
	cookie   map[string]*regexp.Regexp
	meta     map[string]*regexp.Regexp
	html     []*regexp.Regexp
	script   []*regexp.Regexp
	contenut []*regexp.Regexp
}

type tabella struct {
	Versione string
	Firme    []*firmaCompilata
	perNome  map[string]*firmaCompilata
}

var (
	tabOnce sync.Once
	tab     *tabella
	tabErr  error

	nomeTecnologia = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	cpeVP          = regexp.MustCompile(`^[a-z0-9_.-]+:[a-z0-9_.-]+$`)
)

// Tabella ritorna la tabella delle firme compilata.
func Tabella() (*tabella, error) {
	tabOnce.Do(func() { tab, tabErr = compila(firmeJSON) })
	return tab, tabErr
}

func compila(dati []byte) (*tabella, error) {
	var g struct {
		Versione   string           `json:"version"`
		Tecnologie map[string]Firma `json:"technologies"`
	}
	dec := json.NewDecoder(bytes.NewReader(dati))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("tabella delle firme non interpretabile: %v", err)
	}
	t := &tabella{Versione: g.Versione, perNome: map[string]*firmaCompilata{}}
	re := func(nome, campo, s string) (*regexp.Regexp, error) {
		if s == "" {
			return nil, nil
		}
		r, err := regexp.Compile(s)
		if err != nil {
			return nil, fmt.Errorf("firma %s, %s: %v", nome, campo, err)
		}
		return r, nil
	}
	nomi := make([]string, 0, len(g.Tecnologie))
	for n := range g.Tecnologie {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	for _, n := range nomi {
		f := g.Tecnologie[n]
		if !nomeTecnologia.MatchString(n) || strings.TrimSpace(f.Etichetta) == "" {
			return nil, fmt.Errorf("firma %q senza nome o etichetta validi", n)
		}
		if f.CPE != "" && !cpeVP.MatchString(f.CPE) {
			return nil, fmt.Errorf("firma %s: CPE %q non nella forma vendor:product", n, f.CPE)
		}
		c := &firmaCompilata{Nome: n, Firma: f, header: map[string]*regexp.Regexp{}, cookie: map[string]*regexp.Regexp{}, meta: map[string]*regexp.Regexp{}}
		for k, v := range f.Header {
			r, err := re(n, "header "+k, v)
			if err != nil {
				return nil, err
			}
			c.header[strings.ToLower(k)] = r
		}
		for k, v := range f.Cookie {
			r, err := re(n, "cookie "+k, v)
			if err != nil {
				return nil, err
			}
			c.cookie[k] = r
		}
		for k, v := range f.Meta {
			r, err := re(n, "meta "+k, v)
			if err != nil {
				return nil, err
			}
			c.meta[strings.ToLower(k)] = r
		}
		for campo, lista := range map[string][]string{"html": f.HTML, "scripts": f.Script, "script_content": f.ContenutoScript} {
			for _, v := range lista {
				r, err := re(n, campo, v)
				if err != nil {
					return nil, err
				}
				switch campo {
				case "html":
					c.html = append(c.html, r)
				case "scripts":
					c.script = append(c.script, r)
				default:
					c.contenut = append(c.contenut, r)
				}
			}
		}
		t.Firme = append(t.Firme, c)
		t.perNome[n] = c
	}
	for _, f := range t.Firme {
		for _, i := range f.Implica {
			if t.perNome[i] == nil {
				return nil, fmt.Errorf("firma %s implica %q, che non esiste", f.Nome, i)
			}
		}
	}
	return t, nil
}
