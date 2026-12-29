package main

import (
	"context"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

func (c *crawler) accoda(grezza *url.URL, prof int, fonte string) bool {
	if grezza == nil || (grezza.Scheme != "http" && grezza.Scheme != "https") || grezza.Host == "" {
		return false
	}
	if !c.stessoHost(grezza) {
		c.registraHost(grezza)
		return false
	}
	u := c.pulita(grezza)
	c.registra(grezza, fonte, "")
	k := chiave(u)
	if c.accodate[k] {
		return false
	}
	c.accodate[k] = true

	percorso := u.Path
	switch {
	case azione.MatchString(u.EscapedPath() + "?" + grezza.RawQuery):
		c.segnaSalto(u, saltoAzione)
		return false
	case escluso(c.o.Escludi, percorso):
		c.segnaSalto(u, saltoEsclusa)
		return false
	case estensioniStatiche[strings.ToLower(path.Ext(percorso))]:
		c.segnaSalto(u, saltoStatico)
		return false
	// La pagina di partenza l'ha chiesta l'utente: robots.txt non la esclude.
	case fonte != fontePartenza && c.o.Robots && c.robots != nil && !c.robots.Ammesso(robotsPath(u, grezza)):
		c.segnaSalto(u, saltoRobots)
		return false
	case prof > c.o.MaxProfondita:
		c.segnaSalto(u, saltoProfondita)
		return false
	}
	m := Modello(u, c.o.MantieniQuery)
	if c.modelli[m] >= c.o.PerModello {
		c.segnaSalto(u, saltoModello)
		return false
	}
	c.modelli[m]++
	c.coda = append(c.coda, elemento{u: u, prof: prof, fonte: fonte})
	return true
}

// robotsPath e' il percorso con la query originale, come lo confronta
// robots.txt.
func robotsPath(u, grezza *url.URL) string {
	p := u.EscapedPath()
	if grezza.RawQuery != "" {
		p += "?" + grezza.RawQuery
	}
	return p
}

func escluso(regole []*regexp.Regexp, percorso string) bool {
	for _, re := range regole {
		if re.MatchString(percorso) {
			return true
		}
	}
	return false
}

// pausa aspetta fra una pagina e l'altra allo stesso host. La prima pagina
// non aspetta.
func (c *crawler) pausa(ctx context.Context) error {
	defer func() { c.visitate++ }()
	if c.visitate == 0 || c.o.Pausa <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(c.o.Pausa)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// visitaPagina apre una pagina col browser e, se e' andata, ne accoda i link.
