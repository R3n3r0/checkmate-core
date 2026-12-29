package main

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// ---------------------------------------------------------------------------
// Analisi HTML della pagina resa dal browser.

// Analisi e' cio' che si ricava dall'HTML di una pagina.
type Analisi struct {
	Titolo string
	Link   []*url.URL
	Script []*url.URL
	Form   []formGrezzo
}

type formGrezzo struct {
	Action *url.URL
	Metodo string
	Campi  []Campo
}

// maxToken limita i token letti da una pagina: oltre, la pagina e' rumore o
// un tentativo di far girare a vuoto il parser.
const maxToken = 200000

// Analizza legge l'HTML reso dal browser con il tokenizer di x/net/html:
// link, script, form e titolo, con le URL risolte rispetto a <base href> o
// alla URL della pagina. Il JavaScript l'ha gia' eseguito il browser; qui si
// legge solo il DOM serializzato.
func Analizza(corpo []byte, pagina *url.URL) Analisi {
	if len(corpo) > maxCorpoPagina {
		corpo = corpo[:maxCorpoPagina]
	}
	var a Analisi
	base := pagina
	z := html.NewTokenizer(bytes.NewReader(corpo))
	var form *formGrezzo
	inTitolo, conBase := false, false
	risolvi := func(v string) *url.URL {
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(v, "#") {
			return nil
		}
		l := strings.ToLower(v)
		for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "about:", "blob:", "sms:", "ftp:"} {
			if strings.HasPrefix(l, p) {
				return nil
			}
		}
		u, err := base.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil
		}
		u.Fragment, u.RawFragment, u.User = "", "", nil
		return u
	}
	for n := 0; n < maxToken; n++ {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if form != nil {
				a.Form = append(a.Form, *form)
			}
			return a
		case html.TextToken:
			if inTitolo && a.Titolo == "" {
				a.Titolo = tronca(strings.Join(strings.Fields(string(z.Text())), " "), maxTitolo)
			}
		case html.EndTagToken:
			nome, _ := z.TagName()
			switch string(nome) {
			case "title":
				inTitolo = false
			case "form":
				if form != nil {
					a.Form = append(a.Form, *form)
					form = nil
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			nomeB, haAttr := z.TagName()
			nome := string(nomeB)
			attr := map[string]string{}
			for haAttr {
				var k, v []byte
				k, v, haAttr = z.TagAttr()
				if _, gia := attr[string(k)]; !gia {
					attr[string(k)] = string(v)
				}
			}
			switch nome {
			case "title":
				inTitolo = tt == html.StartTagToken
			case "base":
				if !conBase {
					if u, err := pagina.Parse(strings.TrimSpace(attr["href"])); err == nil && attr["href"] != "" {
						base, conBase = u, true
					}
				}
			case "a", "area":
				if u := risolvi(attr["href"]); u != nil {
					a.Link = append(a.Link, u)
				}
			case "link":
				rel := strings.ToLower(attr["rel"])
				if strings.Contains(rel, "modulepreload") || (strings.Contains(rel, "preload") && strings.EqualFold(attr["as"], "script")) {
					if u := risolvi(attr["href"]); u != nil {
						a.Script = append(a.Script, u)
					}
					continue
				}
				if strings.Contains(rel, "alternate") || strings.Contains(rel, "next") || strings.Contains(rel, "prev") {
					if u := risolvi(attr["href"]); u != nil {
						a.Link = append(a.Link, u)
					}
				}
			case "iframe", "frame":
				if u := risolvi(attr["src"]); u != nil {
					a.Link = append(a.Link, u)
				}
			case "script":
				if u := risolvi(attr["src"]); u != nil {
					a.Script = append(a.Script, u)
				}
			case "form":
				if form != nil {
					a.Form = append(a.Form, *form)
				}
				act := attr["action"]
				var u *url.URL
				if strings.TrimSpace(act) == "" {
					c := *pagina
					c.Fragment, c.RawFragment = "", ""
					u = &c
				} else {
					u = risolvi(act)
				}
				form = &formGrezzo{Action: u, Metodo: attr["method"]}
			case "input", "select", "textarea", "button":
				if form == nil {
					continue
				}
				nm := strings.TrimSpace(attr["name"])
				if nm == "" || len(form.Campi) >= maxCampiForm {
					continue
				}
				tipo := strings.ToLower(strings.TrimSpace(attr["type"]))
				switch {
				case nome != "input":
					tipo = nome
				case tipo == "":
					tipo = "text"
				}
				form.Campi = append(form.Campi, Campo{Nome: tronca(nm, maxNomeCampo), Tipo: tronca(tipo, 20)})
			}
		}
	}
	if form != nil {
		a.Form = append(a.Form, *form)
	}
	return a
}
