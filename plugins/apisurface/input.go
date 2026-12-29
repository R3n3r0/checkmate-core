package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

func risolviURL(cfg config, dati map[string]any) (string, []string, error) {
	if u := strings.TrimSpace(cfg.URL); u != "" {
		return u, nil, nil
	}
	v, ok := xform.SoloValore(dati, "url")
	if !ok {
		return "", nil, fmt.Errorf("URL mancante: indicala in configurazione o collega un nodo a monte")
	}
	if l, ok := v.([]any); ok && cfg.URLPath == "" {
		return daFindingHTTPExposure(l)
	}
	if p := strings.TrimSpace(cfg.URLPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", nil, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	if _, ok := v.(string); !ok {
		return "", nil, fmt.Errorf("la URL in ingresso non e' una stringa: indica url_path")
	}
	u := strings.TrimSpace(xform.ToString(v))
	if u == "" {
		return "", nil, fmt.Errorf("URL vuota nel dato in ingresso")
	}
	return u, nil, nil
}

// daFindingHTTPExposure legge l'uscita findings di http-exposure: la base e'
// l'asset del primo finding http-exposure, e i percorsi delle specifiche che
// ha trovato sotto quella base (/openapi.json, /swagger.json, /api-docs)
// diventano i primi da provare. Gli altri finding si ignorano.
func daFindingHTTPExposure(l []any) (string, []string, error) {
	base := ""
	var extra []string
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok || m["kind"] != "http-exposure" {
			continue
		}
		asset, _ := m["asset"].(string)
		if asset == "" {
			continue
		}
		if base == "" {
			base = asset
		}
		k, _ := m["key"].(string)
		if asset != base || len(extra) >= maxPercorsi || !percorsoValido.MatchString(k) || strings.Contains(k, "..") {
			continue
		}
		basso := strings.ToLower(k)
		if strings.Contains(basso, "openapi") || strings.Contains(basso, "swagger") || strings.Contains(basso, "api-docs") {
			extra = append(extra, k)
		}
	}
	if base == "" {
		return "", nil, fmt.Errorf("in ingresso una lista senza finding http-exposure: collega una URL o indica url_path")
	}
	return base, extra, nil
}

// maxEndpointExtra sono i percorsi in piu' presi dalla porta endpoints, per
// tipo: con quelli noti restano sotto maxPercorsi.
const maxEndpointExtra = 15

// leggiEndpoint sceglie fra gli endpoint in ingresso (URL assolute dello
// stesso host o percorsi assoluti; stringhe o oggetti con url o path) quelli
// che sembrano una specifica o un endpoint GraphQL. Gli altri host non si
// contattano.
func leggiEndpoint(v any, base *url.URL) (spec, gql []string) {
	visti := map[string]bool{}
	var visita func(x any, prof int)
	visita = func(x any, prof int) {
		if prof > 3 || len(spec)+len(gql) >= 2*maxEndpointExtra {
			return
		}
		switch e := x.(type) {
		case []any:
			for i, y := range e {
				if i >= 10000 {
					return
				}
				visita(y, prof+1)
			}
		case map[string]any:
			for _, k := range []string{"url", "path", "endpoint"} {
				if s, ok := e[k].(string); ok {
					visita(s, prof+1)
					return
				}
			}
		case string:
			s := strings.TrimSpace(e)
			p := s
			if strings.Contains(s, "://") {
				u, err := url.Parse(s)
				if err != nil || !strings.EqualFold(u.Hostname(), base.Hostname()) {
					return
				}
				p = u.EscapedPath()
			} else if i := strings.IndexAny(p, "?#"); i >= 0 {
				p = p[:i]
			}
			if len(p) > maxLunghezzaPath || !percorsoValido.MatchString(p) || strings.Contains(p, "..") || visti[p] {
				return
			}
			visti[p] = true
			basso := strings.ToLower(p)
			switch {
			case (strings.Contains(basso, "openapi") || strings.Contains(basso, "swagger") || strings.Contains(basso, "api-docs")) && len(spec) < maxEndpointExtra:
				spec = append(spec, p)
			case strings.Contains(basso, "graphql") && len(gql) < maxEndpointExtra:
				gql = append(gql, p)
			}
		}
	}
	visita(v, 0)
	return spec, gql
}
