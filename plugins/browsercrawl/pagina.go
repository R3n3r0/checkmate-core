package main

import (
	"context"
	"net/url"
	"sort"
	"strings"
)

func (c *crawler) visitaPagina(ctx context.Context, e elemento) {
	p := Pagina{URL: e.u.String(), Profondita: e.prof, Modello: Modello(e.u, c.o.MantieniQuery), Fonte: e.fonte}
	if ep := c.endpSet[chiave(e.u)]; ep != nil {
		ep.Visitata = true
	}
	if err := c.pausa(ctx); err != nil {
		return
	}
	r, err := c.nav.apri(ctx, e.u.String())
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		p.Errore = oscuraTesto(spiegaErrore(tronca(err.Error(), 200)), c.proxy)
		c.pagine = append(c.pagine, p)
		return
	}
	c.richieste += r.richieste
	c.bloccate += r.bloccate
	if r.authSito {
		c.avvisa("%s chiede un'autenticazione: nessuna credenziale è stata provata", e.u.EscapedPath())
	}
	p.Status, p.Titolo = r.status, tronca(r.titolo, maxTitolo)
	if r.errore != "" {
		p.Errore = oscuraTesto(spiegaErrore(tronca(r.errore, 200)), c.proxy)
	}

	// URL di arrivo dopo i redirect.
	base := e.u
	if r.finale != "" {
		if fin, err := NormalizzaURL(r.finale, c.o.MantieniQuery); err == nil {
			if chiave(c.pulita(fin)) != chiave(e.u) {
				p.Finale = c.pulita(fin).String()
				if c.stessoHost(fin) {
					base = fin
					c.accodate[chiave(c.pulita(fin))] = true
					if ep := c.registra(fin, fonteRedirect, ""); ep != nil {
						ep.Visitata = true
					}
				} else {
					c.registraHost(fin)
				}
			}
		}
	}
	c.pagine = append(c.pagine, p)
	idx := len(c.pagine) - 1

	// CAPTCHA/MFA dal vivo: se nell'HTML reso resta un challenge (nessun
	// meccanismo legittimo del cliente l'ha fatto saltare) il plugin NON prova
	// a risolverlo, emette l'alert «serve interazione umana». Un widget CAPTCHA
	// di vendor (forte) pota il ramo: dietro non c'e' nulla di accessibile
	// finche' una persona non risolve e ri-consegna la sessione. Un marcatore
	// debole (parole generiche in un contesto di login) segnala soltanto, senza
	// potare: la pagina potrebbe avere comunque link utili da seguire.
	if p.Errore == "" && len(r.html) > 0 {
		if tipo, descr, forte, trovato := rilevaChallenge(r.html); trovato {
			asset := p.URL
			if p.Finale != "" {
				asset = p.Finale
			}
			c.registraInterazione(asset, tipo, descr)
			if forte {
				return
			}
		}
	}

	if p.Errore != "" || r.status >= 300 || len(r.html) == 0 {
		return
	}
	an := Analizza(r.html, base)
	if c.pagine[idx].Titolo == "" {
		c.pagine[idx].Titolo = an.Titolo
	}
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
		// sull'action di un form puo' comunque fare qualcosa). Nessun form
		// viene inviato.
		c.registra(action, fonteForm, metodo)
	} else {
		c.registraHost(action)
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
