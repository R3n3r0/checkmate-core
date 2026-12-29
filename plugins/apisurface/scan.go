package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
)

func (a *analisi) esegui(ctx context.Context) {
	a.viste, a.chiavi = map[string]bool{}, map[string]bool{}
	a.cercaSpec(ctx)
	if a.o.GraphQL {
		for _, p := range a.o.GraphQLPaths {
			if ctx.Err() != nil {
				return
			}
			if e, ok := a.sondaGraphQL(ctx, p); ok && (e.Endpoint || e.IDE != "") {
				a.graphql = append(a.graphql, e)
			}
		}
	}
	if a.o.DocsUI {
		a.cercaDocs(ctx)
	}
	if a.o.Probe {
		a.sondaOperazioni(ctx)
	}
	a.costruisci()
}

// candidatiSpec sono le URL da provare: spec_url, o i percorsi noti alla
// radice e, se la URL ha un percorso, anche sotto quel percorso.
func (a *analisi) candidatiSpec() []*url.URL {
	if a.o.SpecURL != nil {
		return []*url.URL{a.o.SpecURL}
	}
	visti := map[string]bool{}
	var out []*url.URL
	prefissi := []string{""}
	if p := strings.TrimRight(a.base.Path, "/"); p != "" {
		prefissi = append(prefissi, p)
	}
	for _, pre := range prefissi {
		for _, p := range a.o.SpecPaths {
			u := &url.URL{Scheme: a.base.Scheme, Host: a.base.Host, Path: pre + p}
			if !visti[u.String()] {
				visti[u.String()] = true
				out = append(out, u)
			}
		}
	}
	return out
}

func (a *analisi) cercaSpec(ctx context.Context) {
	impronte := map[string]bool{}
	for _, u := range a.candidatiSpec() {
		if ctx.Err() != nil || len(a.spec) >= maxSpec {
			return
		}
		r, err := a.richiesta(ctx, http.MethodGet, u, "application/json, application/yaml;q=0.9, */*;q=0.5", nil, maxCorpoSpec)
		if err != nil {
			a.avvisa("specifica %s: %s", u.EscapedPath(), err)
			continue
		}
		if r.Status != http.StatusOK {
			continue
		}
		if r.Oltre {
			a.avvisa("specifica %s oltre %d MiB: non letta", u.EscapedPath(), maxCorpoSpec>>20)
			continue
		}
		h := sha256.Sum256(bytes.TrimSpace(r.Corpo))
		if impronte[hex.EncodeToString(h[:])] {
			continue
		}
		s, err := LeggiSpecifica(r.Corpo, a.o.MaxOperazioni)
		if err != nil {
			// Un 200 che non e' una specifica (la SPA che risponde a tutto)
			// non e' un errore: semplicemente qui non c'e'.
			if a.o.SpecURL != nil {
				a.avvisa("spec_url: %s", err)
			}
			continue
		}
		impronte[hex.EncodeToString(h[:])] = true
		if s.Troncata {
			a.avvisa("specifica %s: lette solo le prime %d operazioni", u.EscapedPath(), a.o.MaxOperazioni)
		}
		t := specTrovata{URL: u, Spec: s, Server: valutaServer(s.Server, u, a.base.Hostname()), Probe: map[int]esitoProbe{}}
		t.Sondabile = len(t.Server) == 0
		for _, srv := range t.Server {
			if srv.InScope {
				t.BasePath, t.Sondabile = srv.Path, true
				break
			}
		}
		if t.BasePath == "" && s.Formato == "swagger" {
			t.BasePath = strings.TrimRight(s.BasePath, "/")
		}
		a.spec = append(a.spec, t)
	}
}

func (a *analisi) cercaDocs(ctx context.Context) {
	for _, p := range docsDefault {
		if ctx.Err() != nil {
			return
		}
		u := &url.URL{Scheme: a.base.Scheme, Host: a.base.Host, Path: p}
		r, err := a.richiesta(ctx, http.MethodGet, u, "text/html,application/xhtml+xml", nil, maxCorpoPagina)
		if err != nil {
			a.avvisa("documentazione %s: %s", p, err)
			continue
		}
		if r.Status != http.StatusOK || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
			continue
		}
		basso := strings.ToLower(string(r.Corpo))
		for _, f := range firmeDocs {
			if strings.Contains(basso, f.firma) {
				a.docs = append(a.docs, docsTrovata{Path: p, Prodotto: f.nome})
				break
			}
		}
	}
}

// sondaOperazioni chiama le operazioni GET e HEAD senza parametri, sullo
// stesso host, senza credenziali. Una risposta 2xx che non e' HTML conferma
// l'accesso anonimo: una SPA risponde 200 con la pagina a qualunque percorso.
func (a *analisi) sondaOperazioni(ctx context.Context) {
	for i := range a.spec {
		t := &a.spec[i]
		if !t.Sondabile {
			a.avvisa("probe saltato per %s: nessun server della specifica e' su questo host", t.URL.EscapedPath())
			continue
		}
		for j, op := range t.Spec.Operazioni {
			if a.probe >= a.o.MaxProbes || ctx.Err() != nil {
				return
			}
			if (op.Metodo != http.MethodGet && op.Metodo != http.MethodHead) || !op.SenzaParametri {
				continue
			}
			p := t.BasePath + op.Path
			if !percorsoValido.MatchString(p) {
				continue
			}
			a.probe++
			u := &url.URL{Scheme: a.base.Scheme, Host: a.base.Host, Path: p}
			r, err := a.richiesta(ctx, op.Metodo, u, "application/json, */*;q=0.5", nil, maxCorpoProbe)
			if err != nil {
				a.avvisa("probe %s %s: %s", op.Metodo, p, err)
				continue
			}
			e := esitoProbe{Status: r.Status, Esito: "other"}
			switch {
			case r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden:
				e.Esito = "protected"
			case r.Status >= 200 && r.Status < 300 && !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html"):
				e.Esito = "open"
			}
			t.Probe[j] = e
		}
	}
}
