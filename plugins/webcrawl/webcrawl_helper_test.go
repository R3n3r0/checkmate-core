package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

const home = `<!doctype html><html><head><title>  Home   del sito </title>
<script src="/static/app.js?v=123"></script>
<script src="https://cdn.example.com/lib.js"></script>
<link rel="modulepreload" href="/static/mod.js">
<link rel="stylesheet" href="/static/site.css">
</head><body>
<a href="/about#team">Chi siamo</a>
<a href="/logout">Esci</a>
<a href="/account/delete?id=1">Cancella</a>
<a href="/img/logo.png">logo</a>
<a href="https://altro.example.org/">fuori</a>
<a href="mailto:info@example.com">mail</a>
<a href="javascript:void(0)">js</a>
<a href="/admin/pannello">admin</a>
<a href="/cerca?q=uno&token=VALORE-SEGRETO-123">cerca</a>
%s
<form action="/login" method="post">
  <input type="hidden" name="csrf" value="CSRF-SEGRETISSIMO">
  <input name="utente"><input type="password" name="password">
  <button name="invia">Entra</button>
</form>
<form action="/upload" method="post" enctype="multipart/form-data"><input type="file" name="documento"></form>
</body></html>`

func sito(t *testing.T, robots string, robotsStatus int) (*httptest.Server, *int64) {
	t.Helper()
	var richieste int64
	var prodotti strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&prodotti, `<a href="/prodotti/%d">p%d</a>`, i, i)
	}
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&richieste, 1)
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, home, prodotti.String())
		case r.URL.Path == "/robots.txt":
			w.WriteHeader(robotsStatus)
			fmt.Fprint(w, robots)
		case r.URL.Path == "/sitemap.xml":
			fmt.Fprintf(w, `<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>%s/sitemap-1.xml.gz</loc></sitemap></sitemapindex>`, srv.URL)
		case r.URL.Path == "/sitemap-1.xml.gz":
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			fmt.Fprintf(zw, `<urlset><url><loc>%s/dal-sitemap</loc></url><url><loc>https://fuori.example.net/x</loc></url></urlset>`, srv.URL)
			zw.Close()
			w.Write(buf.Bytes())
		case r.URL.Path == "/logout", strings.HasPrefix(r.URL.Path, "/account/delete"):
			t.Errorf("visitata una URL vietata: %s", r.URL.Path)
		case r.URL.Path == "/vecchia":
			http.Redirect(w, r, "/about", http.StatusMovedPermanently)
		case r.URL.Path == "/esterna":
			http.Redirect(w, r, "https://altro.example.org/", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><title>%s</title><a href="/">home</a><a href="/vecchia">v</a><a href="/esterna">e</a></html>`, r.URL.Path)
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &richieste
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := webcrawl{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func urlPagine(out plugincontract.Output) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, p := range out.Data["pages"].([]any) {
		pm := p.(map[string]any)
		u, _ := url.Parse(pm["url"].(string))
		m[u.RequestURI()] = pm
	}
	return m
}

func keys(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
