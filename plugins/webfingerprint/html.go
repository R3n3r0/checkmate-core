package main

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// maxTokenHTML limita i token letti dal tokenizer.
const maxTokenHTML = 200000

// leggiHTML ricava meta, script e icone da una pagina. Le URL sono risolte
// rispetto alla pagina.
func leggiHTML(corpo []byte, pagina *url.URL) (meta map[string][]string, script []*url.URL, icone []*url.URL) {
	meta = map[string][]string{}
	z := html.NewTokenizer(bytes.NewReader(corpo))
	for n := 0; n < maxTokenHTML; n++ {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		nomeB, haAttr := z.TagName()
		nome := string(nomeB)
		if nome != "meta" && nome != "script" && nome != "link" {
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
		switch nome {
		case "meta":
			k := strings.ToLower(strings.TrimSpace(attr["name"]))
			if k == "" {
				k = strings.ToLower(strings.TrimSpace(attr["property"]))
			}
			if k == "" {
				k = strings.ToLower(strings.TrimSpace(attr["id"]))
			}
			if k != "" && len(meta[k]) < 5 {
				meta[k] = append(meta[k], tronca(strings.TrimSpace(attr["content"]), 200))
			}
		case "script":
			if u := risolvi(pagina, attr["src"]); u != nil && len(script) < maxScriptPagina {
				script = append(script, u)
			}
		case "link":
			rel := strings.ToLower(attr["rel"])
			if strings.Contains(rel, "icon") && !strings.Contains(rel, "apple") && !strings.Contains(rel, "mask") {
				if u := risolvi(pagina, attr["href"]); u != nil && len(icone) < 5 {
					icone = append(icone, u)
				}
			}
		}
	}
	return
}

func risolvi(pagina *url.URL, v string) *url.URL {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(strings.ToLower(v), "data:") {
		return nil
	}
	u, err := pagina.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	return u
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
