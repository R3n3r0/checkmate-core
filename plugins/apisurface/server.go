package main

import (
	"net/url"
	"strings"
)

// Server di una specifica, valutati rispetto al bersaglio.
type serverDichiarato struct {
	URL      string `json:"url"`
	Host     string `json:"host,omitempty"`
	Schema   string `json:"scheme,omitempty"`
	InScope  bool   `json:"in_scope"`
	Relativo bool   `json:"relative,omitempty"`
	// Path e' il percorso base del server, usato per il probe se in scope.
	Path string `json:"-"`
}

// valutaServer risolve le URL dei server rispetto alla specifica e dice se
// sono sullo stesso host del bersaglio. Quelli fuori scope si riportano ma
// non si contattano mai.
func valutaServer(server []string, spec *url.URL, bersaglio string) []serverDichiarato {
	out := []serverDichiarato{}
	for _, s := range server {
		// Le variabili {region} non sono risolvibili: si sostituiscono con un
		// segnaposto che resta un'etichetta valida.
		pulita := variabileServer.ReplaceAllString(s, "x")
		u, err := url.Parse(pulita)
		if err != nil {
			out = append(out, serverDichiarato{URL: s})
			continue
		}
		d := serverDichiarato{URL: s}
		if u.Host == "" {
			d.Relativo = true
			u = spec.ResolveReference(u)
		}
		d.Host = strings.ToLower(u.Hostname())
		d.Schema = strings.ToLower(u.Scheme)
		d.InScope = strings.EqualFold(u.Hostname(), bersaglio)
		d.Path = strings.TrimRight(u.EscapedPath(), "/")
		out = append(out, d)
	}
	return out
}
