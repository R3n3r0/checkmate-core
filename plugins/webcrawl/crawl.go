package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/httpcore"
)

type crawler struct {
	o      opzioni
	client *httpcore.Client

	robots    *regoleRobots
	richieste int
	fermo     string // motivo per cui la visita si e' fermata prima

	risposte       []rispostaCatturata // porta responses, se accesa
	byteRisposte   int
	budgetRisposte bool // true una volta superato il tetto di byte

	coda      []elemento
	accodate  map[string]bool
	modelli   map[string]int
	pagine    []Pagina
	script    []string
	scriptSet map[string]bool
	form      []Form
	formSet   map[string]bool
	endpoint  []*Endpoint
	endpSet   map[string]*Endpoint
	saltati   map[string]int
	esterni   int
	avvisi    []string
}

func nuovoCrawler(o opzioni) *crawler {
	c := &crawler{
		o: o, accodate: map[string]bool{}, modelli: map[string]int{}, scriptSet: map[string]bool{},
		formSet: map[string]bool{}, endpSet: map[string]*Endpoint{}, saltati: map[string]int{},
	}
	// Un redirect fuori dall'origine (altro scheme, host o porta) esce dal
	// perimetro: ci si ferma sulla risposta di redirect. Ogni richiesta parte
	// comunque da un URL sullo stesso host del crawl, quindi l'origine della
	// richiesta coincide con la Base: RedirectStessaOrigine = stessoHost.
	c.client = httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    o.Insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      userAgent,
		RequestTimeout: timeoutRichiesta,
		Redirect:       httpcore.RedirectStessaOrigine,
		MaxRedirect:    maxRedirectStesso,
	})
	return c
}

func (c *crawler) stessoHost(u *url.URL) bool {
	return u.Scheme == c.o.Base.Scheme && strings.EqualFold(u.Host, c.o.Base.Host)
}

func (c *crawler) avvisa(format string, a ...any) {
	if len(c.avvisi) < maxAvvisi {
		c.avvisi = append(c.avvisi, fmt.Sprintf(format, a...))
	}
}

// Visita esegue il crawl: robots.txt, la pagina di partenza, la sitemap,
// poi i link in ampiezza. Allo scadere del timeout si tiene quanto trovato.
func (c *crawler) Visita(ctx context.Context) *esito {
	ctx, cancel := context.WithTimeout(ctx, c.o.Timeout)
	defer cancel()

	c.leggiRobots(ctx)
	c.accoda(c.o.Base, 0, fontePartenza)
	// La pagina di partenza prima della sitemap: una sitemap con migliaia di
	// URL non deve togliere il posto ai link della home.
	if len(c.coda) > 0 {
		primo := c.coda[0]
		c.coda = c.coda[1:]
		c.visitaPagina(ctx, primo)
	}
	c.accodaRobots()
	if c.o.Sitemap && c.fermo == "" {
		c.leggiSitemap(ctx)
	}
	if c.o.Wayback && c.fermo == "" {
		c.leggiWayback(ctx)
	}
	for len(c.coda) > 0 && c.fermo == "" {
		if ctx.Err() != nil {
			c.fermo = "tempo scaduto"
			break
		}
		if len(c.pagine) >= c.o.MaxPagine {
			for _, e := range c.coda {
				c.segnaSalto(e.u, saltoLimite)
			}
			c.coda = nil
			break
		}
		e := c.coda[0]
		c.coda = c.coda[1:]
		c.visitaPagina(ctx, e)
	}
	if ctx.Err() != nil && c.fermo == "" {
		c.fermo = "tempo scaduto"
	}
	return c.esito()
}
