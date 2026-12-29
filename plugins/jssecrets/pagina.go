package main

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// maxTokenHTML limita i token letti dal tokenizer.
const maxTokenHTML = 200000

// scriptDellaPagina ricava le URL degli script esterni di una pagina.
func scriptDellaPagina(corpo []byte, pagina *url.URL) []*url.URL {
	var out []*url.URL
	z := html.NewTokenizer(bytes.NewReader(corpo))
	base := pagina
	for n := 0; n < maxTokenHTML; n++ {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		nomeB, haAttr := z.TagName()
		nome := string(nomeB)
		if nome != "script" && nome != "link" && nome != "base" {
			continue
		}
		attr := map[string]string{}
		for haAttr {
			var k, v []byte
			k, v, haAttr = z.TagAttr()
			if _, gia := attr[string(k)]; !gia {
				attr[string(k)] = string(v)
			}
		}
		var v string
		switch nome {
		case "base":
			if b, err := pagina.Parse(strings.TrimSpace(attr["href"])); err == nil && attr["href"] != "" && base == pagina {
				base = b
			}
			continue
		case "script":
			v = attr["src"]
		case "link":
			rel := strings.ToLower(attr["rel"])
			if !strings.Contains(rel, "modulepreload") && !(strings.Contains(rel, "preload") && strings.EqualFold(attr["as"], "script")) {
				continue
			}
			v = attr["href"]
		}
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(strings.ToLower(v), "data:") {
			continue
		}
		u, err := base.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		u.User, u.Fragment, u.RawFragment = nil, "", ""
		u.Host = strings.ToLower(u.Host)
		if len(out) < maxScriptLista {
			out = append(out, u)
		}
	}
	return out
}
