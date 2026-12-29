package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlWayback = "https://web.archive.org"
	// EnvWayback sostituisce la URL di Wayback; esiste per i test.
	EnvWayback = "WEBCRAWL_WAYBACK_URL"
)

// limiteWayback e' condiviso dalle esecuzioni del processo: dal 2026 il CDX
// risponde 429 gia' a poche decine di richieste al minuto.
var limiteWayback = &enrich.Limitatore{Max: richiesteWaybackMn, Finestra: minutoWayback}

func (c *crawler) leggiWayback(ctx context.Context) {
	base, err := enrich.BaseURL(EnvWayback, urlWayback)
	if err != nil {
		c.avvisa("Wayback: %s", err)
		return
	}
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := limiteWayback.Attendi(wctx); err != nil {
		c.avvisa("Wayback: limite di %d richieste al minuto raggiunto, URL archiviate non lette", richiesteWaybackMn)
		return
	}
	q := url.Values{}
	q.Set("url", c.o.Base.Host+"/*")
	q.Set("output", "json")
	q.Set("fl", "original")
	q.Set("collapse", "urlkey")
	q.Set("limit", fmt.Sprint(c.o.WaybackLimite))
	req, err := http.NewRequestWithContext(wctx, http.MethodGet, base+"/cdx/search/cdx?"+q.Encode(), nil)
	if err != nil {
		c.avvisa("Wayback: richiesta non costruibile")
		return
	}
	req.Header.Set("User-Agent", userAgent)
	corpo, status, err := enrich.Leggi(enrich.Client(), req, maxCorpoWayback)
	if err != nil {
		if status == http.StatusTooManyRequests {
			c.avvisa("Wayback ha risposto 429: URL archiviate non lette, riprovare piu' tardi")
			return
		}
		c.avvisa("Wayback: %s", pulisci(err))
		return
	}
	urls, err := InterpretaCDX(corpo)
	if err != nil {
		c.avvisa("Wayback: %s", err)
		return
	}
	n := 0
	for _, s := range urls {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			continue
		}
		// L'archivio tiene anche le versioni http, e a volte la porta
		// esplicita: si riportano all'origine del crawl.
		if !strings.EqualFold(u.Hostname(), c.o.Base.Hostname()) {
			continue
		}
		u.Scheme, u.Host = c.o.Base.Scheme, c.o.Base.Host
		if c.registra(u, fonteWayback, "") != nil {
			n++
		}
	}
	if n == 0 && len(urls) > 0 {
		c.avvisa("Wayback: nessuna URL archiviata dello stesso host")
	}
}

// InterpretaCDX legge la risposta JSON del CDX: una lista di righe, la prima
// e' l'intestazione.
func InterpretaCDX(corpo []byte) ([]string, error) {
	if len(bytes.TrimSpace(corpo)) == 0 {
		return nil, nil
	}
	var righe [][]string
	if err := json.Unmarshal(corpo, &righe); err != nil {
		return nil, errors.New("risposta CDX non interpretabile")
	}
	var out []string
	for i, r := range righe {
		if i == 0 || len(r) == 0 {
			continue
		}
		out = append(out, r[0])
	}
	return out, nil
}
