package main

import (
	"context"
	"net/http"
	"regexp"
	"strings"
)

var (
	reTitolo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reElenco = regexp.MustCompile(`(?i)<title>\s*(index of /|directory listing for /)|<h1>\s*index of /`)
)

// valuta prova una voce. nil, nil = non trovata.
func (s *scanner) valuta(ctx context.Context, p prova, bl map[string]Impronta) (*Trovato, error) {
	r, err := s.richiedi(ctx, p.path)
	if err != nil {
		return nil, err
	}
	switch r.Status {
	case http.StatusNotFound, http.StatusGone, http.StatusBadRequest, http.StatusNotImplemented,
		http.StatusRequestURITooLong, http.StatusMethodNotAllowed:
		return nil, nil
	}
	if Simile(ImprontaDi(r, p.parola), bl[p.gruppo]) {
		return nil, nil
	}
	t := &Trovato{Path: p.path, URL: s.url(p.path), Status: r.Status, Lunghezza: len(r.Corpo), Categoria: p.voce.Categoria, Tipo: tipo(r)}
	switch {
	case r.Status >= 300 && r.Status < 400:
		loc := r.Header.Get("Location")
		if p.gruppo != "/" && s.versoBarra(p.path, loc) {
			// /admin -> /admin/: e' una directory, conta la sua risposta.
			return s.valuta(ctx, prova{path: p.path + "/", voce: p.voce, gruppo: "/", parola: p.parola}, bl)
		}
		t.Esito = "redirect"
		t.Location = s.risolvi(loc)
	case r.Status >= 200 && r.Status < 300:
		t.Esito = "ok"
		if reElenco.Match(r.Corpo) {
			t.Esito = "listing"
		}
		if m := reTitolo.FindSubmatch(r.Corpo); m != nil {
			t.Titolo = tronca(strings.Join(strings.Fields(string(m[1])), " "), 120)
		}
	case r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden:
		t.Esito = "protected"
	case r.Status >= 500:
		t.Esito = "server-error"
	default:
		return nil, nil
	}
	if s.noti[chiaveNota(p.path)] {
		t.Noto = true
	}
	return t, nil
}
