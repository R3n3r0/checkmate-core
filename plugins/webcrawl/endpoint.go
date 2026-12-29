package main

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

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

func (c *crawler) segnaSalto(u *url.URL, motivo string) {
	c.saltati[motivo]++
	if e := c.endpSet[chiave(c.pulita(u))]; e != nil && !e.Visitata && e.Salto == "" {
		e.Salto = motivo
	}
}

// accoda mette in coda una URL se e' dello stesso host e supera i filtri.
// Ritorna false se la URL non verra' visitata.
func (c *crawler) accoda(grezza *url.URL, prof int, fonte string) bool {
	if grezza == nil || (grezza.Scheme != "http" && grezza.Scheme != "https") || grezza.Host == "" {
		return false
	}
	if !c.stessoHost(grezza) {
		c.esterni++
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
