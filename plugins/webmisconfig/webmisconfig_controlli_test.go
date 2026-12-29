package main

import (
	"net/http"
	"testing"
)

func TestSecurityTxtAssente(t *testing.T) {
	srv := avvia(t, &sito{paginaErrore: "not found"})
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"security-txt"}}, nil)
	fs := perChiave(t, out)
	if len(fs) != 1 || fs[keySecurityTxt]["severity"] != "info" || fs[keySecurityTxt]["title"] != "security.txt assente" {
		t.Fatalf("finding: %v", fs)
	}
}

func TestCORSSenzaCredenziali(t *testing.T) {
	srv := avvia(t, &sito{riflettiOrigin: true})
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL, "checks": []string{"cors"}}, nil))
	if fs[keyCORSRiflessa]["severity"] != "medium" || fs[keyCORSNull]["severity"] != "low" {
		t.Fatalf("finding: %v", fs)
	}

	srv = avvia(t, &sito{wildcard: true, credenziali: true})
	fs = perChiave(t, esegui(t, map[string]any{"url": srv.URL, "checks": []string{"cors"}}, nil))
	if len(fs) != 1 || fs[keyCORSWildcard]["severity"] != "low" {
		t.Fatalf("wildcard: %v", fs)
	}
}

func TestValutaPaginaErrore(t *testing.T) {
	casi := []struct {
		corpo, sev string
	}{
		{`<h1>Whitelabel Error Page</h1>`, "low"},
		{`<hr><center>nginx/1.18.0</center>`, "low"},
		{"\tat org.apache.catalina.core.StandardWrapper.service(StandardWrapper.java:123)\n", "medium"},
		{`<b>Fatal error</b>:  Uncaught Error in /var/www/x.php on line <b>3</b>`, "medium"},
		{`You're seeing this error because you have <code>DEBUG = True</code>`, "medium"},
		{`goroutine 1 [running]:`, "medium"},
		{`<html>Pagina non trovata</html>`, ""},
	}
	for _, c := range casi {
		e := ValutaPaginaErrore("https://x", &Risposta{Status: 404, Header: http.Header{}, Corpo: []byte(c.corpo)})
		got := ""
		if e.Finding != nil {
			got = string(e.Finding.Severity)
		}
		if got != c.sev {
			t.Errorf("%q: severity %q, attesa %q", c.corpo, got, c.sev)
		}
	}
}

func TestListingFirme(t *testing.T) {
	for _, corpo := range []string{
		`<title>Directory listing for /x/</title>`,
		`<title>Directory Listing For [/x/]</title>`,
		`<A HREF="/">[To Parent Directory]</A>`,
		`<title>Directory: /x/</title>`,
	} {
		if ok, _ := RiconosciListing(&Risposta{Status: 200, Corpo: []byte(corpo)}); !ok {
			t.Errorf("firma non riconosciuta: %s", corpo)
		}
	}
	if ok, _ := RiconosciListing(&Risposta{Status: 404, Corpo: []byte(`<title>Index of /</title>`)}); ok {
		t.Errorf("un 404 non e' un listing")
	}
}
