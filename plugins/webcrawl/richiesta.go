package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/httpcore"
)

// attendi fa la pausa fra due richieste allo stesso host.
func (c *crawler) attendi(ctx context.Context) error {
	defer func() { c.richieste++ }()
	if c.richieste == 0 || c.o.Pausa <= 0 {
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

// risposta e' cio' che di una risposta serve.
type risposta struct {
	Status int
	Tipo   string
	Header http.Header
	Corpo  []byte
	Finale *url.URL
}

// scarica fa una GET verso l'host del crawl e legge al massimo max byte del
// corpo, solo se il tipo e' fra quelli accettati (vuoto = qualunque).
func (c *crawler) scarica(ctx context.Context, u *url.URL, max int64, accetta func(tipo string) bool) (*risposta, error) {
	if !c.stessoHost(u) {
		// Difesa in profondita': il crawler non esce dall'host.
		return nil, errors.New("URL fuori dall'host del crawl")
	}
	if err := c.attendi(ctx); err != nil {
		return nil, err
	}
	// AcceptType = accetta: httpcore legge il corpo solo se il media type e'
	// accettato (nil = qualunque), come prima. Il timeout per richiesta lo
	// mette il client.
	resp, err := c.client.Fetch(ctx, httpcore.Request{
		Method:     http.MethodGet,
		URL:        u.String(),
		Accept:     "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.5",
		MaxBody:    max,
		AcceptType: accetta,
	})
	if resp == nil {
		if err != nil {
			return nil, errors.New(pulisci(err))
		}
		return nil, errors.New("nessuna risposta")
	}
	r := &risposta{Status: resp.Status, Tipo: resp.Type, Header: resp.Header, Finale: resp.Finale}
	if resp.Rallenta {
		c.fermo = fmt.Sprintf("il server ha risposto %d: la visita si ferma per non sovraccaricarlo (aumentare delay_ms)", resp.Status)
		return r, nil
	}
	r.Corpo = resp.Body
	if resp.Troncata {
		c.avvisa("risposta di %s oltre %d KiB: letta solo in parte", u.EscapedPath(), max>>10)
	}
	return r, nil
}

func tipoHTML(t string) bool {
	return t == "" || t == "text/html" || t == "application/xhtml+xml"
}

// visitaPagina scarica una pagina e, se e' HTML, ne accoda i link.
func (c *crawler) visitaPagina(ctx context.Context, e elemento) {
	p := Pagina{URL: e.u.String(), Profondita: e.prof, Modello: Modello(e.u, c.o.MantieniQuery), Fonte: e.fonte}
	if ep := c.endpSet[chiave(e.u)]; ep != nil {
		ep.Visitata = true
	}
	r, err := c.scarica(ctx, e.u, maxCorpoPagina, tipoHTML)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		p.Errore = err.Error()
		c.pagine = append(c.pagine, p)
		return
	}
	p.Status, p.Tipo = r.Status, r.Tipo
	urlRisposta := e.u
	if r.Finale != nil {
		urlRisposta = r.Finale
	}
	c.catturaRisposta(urlRisposta, r)
	if r.Finale != nil && chiave(c.pulita(r.Finale)) != chiave(e.u) {
		p.Finale = c.pulita(r.Finale).String()
	}
	c.pagine = append(c.pagine, p)
	idx := len(c.pagine) - 1

	// Redirect: la URL di arrivo (stesso host, lo garantisce CheckRedirect)
	// conta come gia' vista; quella di un redirect fuori host si registra
	// come Location, senza seguirla.
	base := e.u
	if r.Finale != nil && chiave(c.pulita(r.Finale)) != chiave(e.u) {
		base = r.Finale
		c.accodate[chiave(c.pulita(r.Finale))] = true
		if ep := c.registra(r.Finale, fonteRedirect, ""); ep != nil {
			ep.Visitata = true
		}
	}
	if r.Status >= 300 || len(r.Corpo) == 0 || !tipoHTML(r.Tipo) {
		return
	}
	an := Analizza(r.Corpo, base)
	c.pagine[idx].Titolo = an.Titolo
	for _, s := range an.Script {
		c.aggiungiScript(s)
	}
	for _, f := range an.Form {
		c.aggiungiForm(p.URL, f)
	}
	for i, l := range an.Link {
		if i >= maxPerPagina {
			c.avvisa("%s ha oltre %d link: gli altri sono ignorati", e.u.EscapedPath(), maxPerPagina)
			break
		}
		c.accoda(l, e.prof+1, fonteLink)
	}
}

func (c *crawler) aggiungiScript(u *url.URL) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	s := (&url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}).String()
	if c.o.MantieniQuery && u.RawQuery != "" {
		s += "?" + u.RawQuery
	}
	if c.scriptSet[s] || len(c.script) >= maxScript {
		return
	}
	c.scriptSet[s] = true
	c.script = append(c.script, s)
}

func (c *crawler) aggiungiForm(pagina string, f formGrezzo) {
	action := f.Action
	if action == nil || (action.Scheme != "http" && action.Scheme != "https") {
		return
	}
	metodo := strings.ToUpper(strings.TrimSpace(f.Metodo))
	if metodo != "POST" {
		metodo = "GET"
	}
	pulita := c.pulita(action)
	k := metodo + " " + chiave(pulita)
	nomi := make([]string, 0, len(f.Campi))
	for _, cm := range f.Campi {
		nomi = append(nomi, cm.Nome)
	}
	sort.Strings(nomi)
	k += " " + strings.Join(nomi, ",")
	if c.stessoHost(action) {
		// L'action e' un endpoint, non una pagina: non si visita mai (una GET
		// sull'action di un form puo' comunque fare qualcosa).
		c.registra(action, fonteForm, metodo)
	}
	if c.formSet[k] || len(c.form) >= maxForm {
		return
	}
	c.formSet[k] = true
	out := Form{Pagina: pagina, Action: pulita.String(), Metodo: metodo, Campi: f.Campi}
	for _, cm := range f.Campi {
		switch cm.Tipo {
		case "password":
			out.Login = true
		case "file":
			out.Upload = true
		}
	}
	if out.Campi == nil {
		out.Campi = []Campo{}
	}
	c.form = append(c.form, out)
}
