package main

import (
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// NormalizzaURL valida la URL e la riduce a schema, host e percorso:
// credenziali, query e frammento (che possono portare un token) si
// scartano. Gli errori citano al massimo schema e host.
func NormalizzaURL(grezza string) (string, error) {
	grezza = strings.TrimSpace(grezza)
	if grezza == "" || len(grezza) > maxLungURL {
		return "", fmt.Errorf("URL vuota o oltre %d caratteri", maxLungURL)
	}
	if !strings.Contains(grezza, "://") {
		grezza = "https://" + grezza
	}
	u, err := url.Parse(grezza)
	if err != nil {
		return "", fmt.Errorf("URL non valida: %s", netguard.Oscura(grezza))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("schema %q non ammesso: solo http e https", tronca(u.Scheme, 20))
	}
	if u.Hostname() == "" || strings.ContainsAny(u.Host, " \t\r\n") {
		return "", fmt.Errorf("URL senza host valido: %s", netguard.Oscura(grezza))
	}
	out := url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	if out.Path == "" {
		out.Path = "/"
	}
	return out.String(), nil
}

// raccogliURL legge le URL dalla config o dalla porta url: una stringa, una
// lista, oggetti con il campo url_path (o url).
func raccogliURL(o opzioni, dati map[string]any) ([]string, error) {
	var grezze []string
	if len(o.urls) > 0 {
		grezze = o.urls
	} else {
		v, ok := xform.SoloValore(dati, "url")
		if !ok {
			return nil, fmt.Errorf("URL mancanti: indicale in urls o collega un nodo a monte")
		}
		var err error
		if grezze, err = appiattisci(v, o.urlPath, nil, 0); err != nil {
			return nil, err
		}
	}
	var out []string
	visti := map[string]bool{}
	for _, g := range grezze {
		u, err := NormalizzaURL(g)
		if err != nil {
			return nil, err
		}
		if !visti[u] {
			visti[u] = true
			out = append(out, u)
		}
		if len(out) > o.maxURL {
			return nil, fmt.Errorf("oltre %d URL (max_urls): restringi a monte o alza max_urls", o.maxURL)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessuna URL in ingresso")
	}
	return out, nil
}

func appiattisci(v any, campo string, out []string, prof int) ([]string, error) {
	if prof > 3 {
		return out, nil
	}
	switch t := v.(type) {
	case nil:
		return out, nil
	case string:
		if s := strings.TrimSpace(t); s != "" {
			out = append(out, s)
		}
	case []any:
		for _, x := range t {
			var err error
			if out, err = appiattisci(x, campo, out, prof+1); err != nil {
				return nil, err
			}
		}
	case []string:
		for _, x := range t {
			out = append(out, x)
		}
	case map[string]any:
		c := campo
		if c == "" {
			c = "url"
		}
		got, ok := xform.Lookup(t, c)
		if !ok {
			return nil, fmt.Errorf("il campo %q non esiste nel dato in ingresso: indica url_path", tronca(c, 60))
		}
		return appiattisci(got, "", out, prof+1)
	default:
		return nil, fmt.Errorf("URL in ingresso di tipo non gestito: stringa, lista o oggetto con url")
	}
	if len(out) > urlMassime*4 {
		return nil, fmt.Errorf("oltre %d URL in ingresso", urlMassime*4)
	}
	return out, nil
}
