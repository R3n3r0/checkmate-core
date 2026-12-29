package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// docSitemap copre sia urlset sia sitemapindex.
type docSitemap struct {
	XMLName xml.Name
	URL     []struct {
		Loc string `xml:"loc"`
	} `xml:"url"`
	Sitemap []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
}

// InterpretaSitemap legge una sitemap o una sitemap index, anche gzip.
// Ritorna le URL delle pagine e quelle delle sitemap annidate.
func InterpretaSitemap(corpo []byte) (pagine, annidate []string, err error) {
	if len(corpo) >= 2 && corpo[0] == 0x1f && corpo[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(corpo))
		if err != nil {
			return nil, nil, errors.New("sitemap gzip illeggibile")
		}
		defer zr.Close()
		espansa, err := io.ReadAll(io.LimitReader(zr, maxSitemapEspansa+1))
		if err != nil {
			return nil, nil, errors.New("sitemap gzip illeggibile")
		}
		if len(espansa) > maxSitemapEspansa {
			return nil, nil, fmt.Errorf("sitemap espansa oltre %d MiB", maxSitemapEspansa>>20)
		}
		corpo = espansa
	}
	var d docSitemap
	dec := xml.NewDecoder(bytes.NewReader(corpo))
	dec.Strict = false
	if err := dec.Decode(&d); err != nil {
		return nil, nil, errors.New("sitemap non interpretabile")
	}
	for _, u := range d.URL {
		if l := strings.TrimSpace(u.Loc); l != "" && len(pagine) < maxURLSitemap {
			pagine = append(pagine, l)
		}
	}
	for _, s := range d.Sitemap {
		if l := strings.TrimSpace(s.Loc); l != "" && len(annidate) < maxSitemap {
			annidate = append(annidate, l)
		}
	}
	return pagine, annidate, nil
}

func (c *crawler) leggiSitemap(ctx context.Context) {
	var coda []string
	if c.robots != nil {
		coda = append(coda, c.robots.Sitemap...)
	}
	if len(coda) == 0 {
		coda = []string{"/sitemap.xml"}
	}
	viste := map[string]bool{}
	lette, totale := 0, 0
	for len(coda) > 0 && lette < maxSitemap && c.fermo == "" && ctx.Err() == nil {
		grezza := coda[0]
		coda = coda[1:]
		u, err := c.o.Base.Parse(grezza)
		if err != nil || !c.stessoHost(u) {
			c.avvisa("sitemap fuori dall'host ignorata")
			continue
		}
		u.Fragment, u.User = "", nil
		if viste[u.String()] {
			continue
		}
		viste[u.String()] = true
		lette++
		r, err := c.scarica(ctx, u, maxCorpoSitemap, nil)
		if err != nil {
			c.avvisa("sitemap %s non letta: %s", u.EscapedPath(), err)
			continue
		}
		if r.Status != http.StatusOK {
			if grezza != "/sitemap.xml" {
				c.avvisa("sitemap %s: status %d", u.EscapedPath(), r.Status)
			}
			continue
		}
		pagine, annidate, err := InterpretaSitemap(r.Corpo)
		if err != nil {
			c.avvisa("sitemap %s: %s", u.EscapedPath(), err)
			continue
		}
		coda = append(coda, annidate...)
		for _, p := range pagine {
			if totale >= maxURLSitemap {
				break
			}
			totale++
			if pu, err := url.Parse(p); err == nil {
				c.accoda(pu, 1, fonteSitemap)
			}
		}
	}
}
