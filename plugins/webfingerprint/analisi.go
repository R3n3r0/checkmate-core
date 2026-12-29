package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/httpcore"
	"go-va-continous-scanner/plugins/netguard"
)

// analisi e' lo stato di un'esecuzione.
type analisi struct {
	o      opzioni
	tab    *tabella
	base   *url.URL
	client *httpcore.Client

	finale    *url.URL
	status    int
	errore    string
	richieste int
	tecnol    []Rilevata
	favicon   []map[string]any
	eolEsiti  map[string]map[string]any
	findings  []plugincontract.Finding
	risposte  []rispostaCatturata
	// eolCompleto e' false se una verifica EOL non ha avuto risposta: i
	// finding eol-software di quel prodotto risulterebbero risolti.
	eolCompleto bool
	avvisi      []string
}

func (a *analisi) avvisa(format string, args ...any) {
	if len(a.avvisi) < maxAvvisi {
		a.avvisi = append(a.avvisi, fmt.Sprintf(format, args...))
	}
}

// risposta e' cio' che di una risposta serve.
type risposta struct {
	Status int
	Header http.Header
	Corpo  []byte
	Finale *url.URL
	Cookie []*http.Cookie
}

func (a *analisi) get(ctx context.Context, u *url.URL, max int64, accept string) (*risposta, error) {
	a.richieste++
	// Un corpo troncato non e' un errore: su HTML parziale il fingerprint
	// lavora comunque. Un 429/503 (ErrRallenta) torna con lo status, come
	// prima: la risposta c'e', solo la sua assenza e' errore.
	resp, err := a.client.Fetch(ctx, httpcore.Request{
		Method:             http.MethodGet,
		URL:                u.String(),
		Accept:             accept,
		MaxBody:            max,
		TolleraTroncamento: true,
	})
	if resp == nil {
		if err != nil {
			return nil, errors.New(pulisci(err))
		}
		return nil, errors.New("nessuna risposta")
	}
	return &risposta{
		Status: resp.Status,
		Header: resp.Header,
		Corpo:  resp.Body,
		Finale: resp.Finale,
		Cookie: (&http.Response{Header: resp.Header}).Cookies(),
	}, nil
}

func (a *analisi) esegui(ctx context.Context) {
	a.eolCompleto = true
	r, err := a.get(ctx, a.base, maxCorpo, "text/html,application/xhtml+xml,*/*;q=0.8")
	if err != nil {
		a.errore = fmt.Sprintf("richiesta a %s fallita: %s", netguard.Oscura(a.base.String()), err)
		return
	}
	a.finale, a.status = r.Finale, r.Status
	urlRisposta := r.Finale
	if urlRisposta == nil {
		urlRisposta = a.base
	}
	a.catturaRisposta(urlRisposta, r)

	s := Segnali{Header: r.Header, Meta: map[string][]string{}}
	for i, c := range r.Cookie {
		if i >= maxCookie {
			break
		}
		s.Cookie = append(s.Cookie, c.Name)
	}
	var script, icone []*url.URL
	if tipoHTML(r.Header.Get("Content-Type")) {
		s.HTML = string(r.Corpo)
		s.Meta, script, icone = leggiHTML(r.Corpo, r.Finale)
	}
	for _, u := range script {
		s.Script = append(s.Script, u.String())
	}
	letti := 0
	for _, u := range script {
		if letti >= a.o.MaxScript || ctx.Err() != nil {
			break
		}
		if !strings.EqualFold(u.Host, r.Finale.Host) {
			continue
		}
		letti++
		sr, err := a.get(ctx, u, maxBundle, "*/*")
		if err != nil {
			a.avvisa("script %s non letto: %s", u.EscapedPath(), err)
			continue
		}
		if sr.Status == http.StatusOK {
			s.Bundle = append(s.Bundle, string(sr.Corpo))
		}
	}
	if a.o.Favicon && ctx.Err() == nil {
		s.Favicon = a.leggiFavicon(ctx, r.Finale, icone)
	}

	for _, t := range a.tab.Riconosci(s) {
		if t.Confidenza >= a.o.MinConfidenza {
			a.tecnol = append(a.tecnol, t)
		}
	}
	a.valutaEOL(ctx)
	a.costruisciFinding()
}

func tipoHTML(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.Contains(ct, "text/html") || strings.Contains(ct, "xhtml")
}

// leggiFavicon scarica la prima icona dichiarata dello stesso host, o
// /favicon.ico, e ne calcola l'mmh3.
func (a *analisi) leggiFavicon(ctx context.Context, pagina *url.URL, icone []*url.URL) []int32 {
	scelta := &url.URL{Scheme: pagina.Scheme, Host: pagina.Host, Path: "/favicon.ico"}
	for _, u := range icone {
		if strings.EqualFold(u.Host, pagina.Host) {
			scelta = u
			break
		}
	}
	r, err := a.get(ctx, scelta, maxFavicon+1, "image/*,*/*;q=0.5")
	if err != nil {
		a.avvisa("favicon non letta: %s", err)
		return nil
	}
	if r.Status != http.StatusOK || len(r.Corpo) == 0 {
		return nil
	}
	if len(r.Corpo) > maxFavicon {
		a.avvisa("favicon oltre %d KiB: hash non calcolato", maxFavicon>>10)
		return nil
	}
	// Molti siti rispondono 200 con la pagina HTML a qualunque percorso: non
	// e' un'icona.
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") {
		return nil
	}
	h := HashFavicon(r.Corpo)
	a.favicon = append(a.favicon, map[string]any{"url": Pulita(scelta), "size": len(r.Corpo), "mmh3": h})
	return []int32{h}
}
