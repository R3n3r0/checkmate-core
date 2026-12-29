package main

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

type crawler struct {
	o   opzioni
	nav navigatore

	// login host-bound (login.go); nil = nessun login.
	login *login

	// clientRobots fa la sola GET /robots.txt attraverso il proxy netguard.
	// nil nei test: robots si imposta a mano.
	clientRobots *http.Client
	proxy        string

	robots   *regoleRobots
	visitate int    // pagine aperte col browser (per la pausa)
	fermo    string // motivo per cui la visita si e' fermata prima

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
	hostEst   []string
	hostSet   map[string]bool
	richieste int
	bloccate  int
	avvisi    []string

	// interazioni sono i finding «serve interazione umana» (login.go),
	// deduplicati per URL+tipo.
	interazioni    []plugincontract.Finding
	interazioniSet map[string]bool
}

func nuovoCrawler(o opzioni, nav navigatore, proxy string) *crawler {
	c := &crawler{
		o: o, nav: nav, proxy: proxy,
		accodate: map[string]bool{}, modelli: map[string]int{}, scriptSet: map[string]bool{},
		formSet: map[string]bool{}, endpSet: map[string]*Endpoint{}, saltati: map[string]int{},
		hostSet: map[string]bool{}, interazioniSet: map[string]bool{},
	}
	if proxy != "" {
		c.clientRobots = clientProxy(proxy, o.IgnoraTLS)
	}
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

// Visita esegue il crawl: robots.txt, la pagina di partenza, poi i link in
// ampiezza. Allo scadere del timeout si tiene quanto trovato.
func (c *crawler) Visita(ctx context.Context) *esito {
	c.leggiRobots(ctx)
	c.accoda(c.o.Base, 0, fontePartenza)
	c.accodaRobots()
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
	return &esito{c: c}
}

// chiave identifica una URL fra quelle gia' accodate.
func chiave(u *url.URL) string {
	return u.Scheme + "://" + strings.ToLower(u.Host) + u.EscapedPath() + "?" + u.RawQuery
}

// pulita ritorna la URL come si mostra in uscita: senza credenziali ne'
// frammento; la query solo se l'utente l'ha chiesta.
func (c *crawler) pulita(u *url.URL) *url.URL {
	out := &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	if out.Path == "" {
		out.Path = "/"
	}
	if c.o.MantieniQuery {
		out.RawQuery = u.RawQuery
	}
	return out
}

// parametri ritorna i nomi dei parametri della query, ordinati.
func parametri(u *url.URL) []string {
	if u.RawQuery == "" {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(q))
	for k := range q {
		if k = strings.TrimSpace(k); k != "" && len(k) <= maxNomeCampo && len(out) < maxParametri {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// registra aggiunge una URL dello stesso host agli endpoint.
func (c *crawler) registra(u *url.URL, fonte, metodo string) *Endpoint {
	p := c.pulita(u)
	k := chiave(p)
	if e, ok := c.endpSet[k]; ok {
		if !contiene(e.Fonti, fonte) {
			e.Fonti = append(e.Fonti, fonte)
		}
		for _, n := range parametri(u) {
			if !contiene(e.Parametri, n) && len(e.Parametri) < maxParametri {
				e.Parametri = append(e.Parametri, n)
			}
		}
		if metodo != "" && e.Metodo == "" {
			e.Metodo = metodo
		}
		return e
	}
	if len(c.endpoint) >= maxEndpoint {
		return nil
	}
	e := &Endpoint{URL: p.String(), Metodo: metodo, Parametri: parametri(u), Fonti: []string{fonte}}
	c.endpoint = append(c.endpoint, e)
	c.endpSet[k] = e
	return e
}

// registraHost tiene traccia degli altri host visti nei link: scoperta di
// superficie, non vengono visitati.
func (c *crawler) registraHost(u *url.URL) {
	h := strings.ToLower(u.Host)
	if h == "" || c.hostSet[h] || len(c.hostEst) >= maxHostEsterni {
		return
	}
	c.hostSet[h] = true
	c.hostEst = append(c.hostEst, h)
}

// registraInterazione aggiunge un finding «serve interazione umana» per una
// pagina con CAPTCHA/MFA, deduplicato per URL+tipo. Mai valori di segreti.
func (c *crawler) registraInterazione(asset, tipo, descr string) {
	k := tipo + " " + asset
	if c.interazioniSet[k] || len(c.interazioni) >= maxAvvisi {
		return
	}
	c.interazioniSet[k] = true
	c.interazioni = append(c.interazioni, findingInterazioneUmana(asset, tipo, descr))
	c.avvisa("%s: CAPTCHA/MFA dal vivo, serve l'intervento di una persona (nessun tentativo di soluzione)", sommaURL(asset))
}

func (c *crawler) segnaSalto(u *url.URL, motivo string) {
	c.saltati[motivo]++
	if e := c.endpSet[chiave(c.pulita(u))]; e != nil && !e.Visitata && e.Salto == "" {
		e.Salto = motivo
	}
}

// accoda mette in coda una URL se e' dello stesso host e supera i filtri.
// Ritorna false se la URL non verra' visitata.
