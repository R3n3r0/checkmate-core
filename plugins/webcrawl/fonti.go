package main

import (
	"bufio"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// robots.txt (RFC 9309)

// regolaRobots e' una riga Allow o Disallow.
type regolaRobots struct {
	modello string
	re      *regexp.Regexp
	ammetti bool
}

// regoleRobots sono le regole del gruppo che vale per il crawler.
type regoleRobots struct {
	regole []regolaRobots
	// tutto vieta ogni percorso: robots.txt ha risposto 5xx.
	tutto bool
	// Sitemap sono le righe Sitemap:, Percorsi i percorsi delle regole.
	Sitemap  []string
	Percorsi []regolaRobots
}

// tokenCrawler e' il nome con cui un robots.txt puo' rivolgersi a web-crawl.
const tokenCrawler = "checkmate"

// InterpretaRobots legge robots.txt. Vale il gruppo con lo user-agent
// "checkmate" (o "checkmate-web-crawl") se c'e', altrimenti quello "*".
func InterpretaRobots(testo string) *regoleRobots {
	type gruppo struct {
		agenti []string
		regole []regolaRobots
	}
	var gruppi []*gruppo
	var corrente *gruppo
	inAgenti := false
	r := &regoleRobots{}
	sc := bufio.NewScanner(strings.NewReader(testo))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for n := 0; sc.Scan() && n < maxRigheRobots; n++ {
		riga := sc.Text()
		if i := strings.IndexByte(riga, '#'); i >= 0 {
			riga = riga[:i]
		}
		k, v, ok := strings.Cut(riga, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "user-agent":
			if !inAgenti || corrente == nil {
				corrente = &gruppo{}
				gruppi = append(gruppi, corrente)
			}
			corrente.agenti = append(corrente.agenti, strings.ToLower(v))
			inAgenti = true
		case "allow", "disallow":
			inAgenti = false
			if corrente == nil || v == "" {
				continue
			}
			reg := regolaRobots{modello: v, ammetti: k == "allow", re: compilaRobots(v)}
			corrente.regole = append(corrente.regole, reg)
			r.Percorsi = append(r.Percorsi, reg)
		case "sitemap":
			if len(r.Sitemap) < maxSitemap {
				r.Sitemap = append(r.Sitemap, v)
			}
		default:
			inAgenti = false
		}
	}
	var nostri, generici []regolaRobots
	for _, g := range gruppi {
		for _, a := range g.agenti {
			switch {
			case a == "*":
				generici = append(generici, g.regole...)
			case a == tokenCrawler || a == "checkmate-web-crawl":
				nostri = append(nostri, g.regole...)
			}
		}
	}
	r.regole = generici
	if len(nostri) > 0 {
		r.regole = nostri
	}
	return r
}

// compilaRobots traduce un modello con * e $ in un'espressione ancorata.
func compilaRobots(m string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i, ch := range m {
		switch {
		case ch == '*':
			b.WriteString(".*")
		case ch == '$' && i == len(m)-1:
			b.WriteString("$")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

// Ammesso dice se il percorso (con l'eventuale query) si puo' visitare: vince
// la regola piu' lunga che corrisponde, e a parita' Allow.
func (r *regoleRobots) Ammesso(percorso string) bool {
	if r == nil || percorso == "/robots.txt" {
		return true
	}
	if r.tutto {
		return false
	}
	lung, ammesso := -1, true
	for _, reg := range r.regole {
		if reg.re == nil || !reg.re.MatchString(percorso) {
			continue
		}
		if l := len(reg.modello); l > lung || (l == lung && reg.ammetti) {
			lung, ammesso = l, reg.ammetti
		}
	}
	return ammesso
}

// prefisso ritorna la parte fissa di un modello (prima di * o $), se e' un
// percorso utilizzabile come URL.
func (reg regolaRobots) prefisso() string {
	p := reg.modello
	if i := strings.IndexAny(p, "*$"); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") || p == "/" {
		return ""
	}
	return p
}

func (c *crawler) leggiRobots(ctx context.Context) {
	u := &url.URL{Scheme: c.o.Base.Scheme, Host: c.o.Base.Host, Path: "/robots.txt"}
	r, err := c.scarica(ctx, u, maxCorpoRobots, nil)
	switch {
	case err != nil:
		c.avvisa("robots.txt non letto: %s", err)
		return
	case r.Status >= 500:
		// RFC 9309: robots.txt irraggiungibile per errore del server vale come
		// divieto totale. Si visita solo la pagina di partenza.
		if c.o.Robots {
			c.robots = &regoleRobots{tutto: true}
			c.avvisa("robots.txt ha risposto %d: per RFC 9309 vale come divieto, si visita solo la pagina di partenza", r.Status)
		}
		return
	case r.Status != http.StatusOK:
		return
	}
	c.robots = InterpretaRobots(string(r.Corpo))
}

// accodaRobots usa i percorsi di robots.txt come fonte: sono negli endpoint
// in ogni caso, e si visitano se ammessi.
func (c *crawler) accodaRobots() {
	if c.robots == nil {
		return
	}
	for _, reg := range c.robots.Percorsi {
		p := reg.prefisso()
		if p == "" {
			continue
		}
		u, err := c.o.Base.Parse(p)
		if err != nil {
			continue
		}
		c.accoda(u, 1, fonteRobots)
	}
}
