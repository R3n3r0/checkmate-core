package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// sito e' un server finto con un comportamento per ogni controllo.
type sito struct {
	// riflettiOrigin rimanda l'Origin ricevuta; credenziali aggiunge
	// Access-Control-Allow-Credentials: true.
	riflettiOrigin bool
	credenziali    bool
	wildcard       bool
	// allow e' l'header Allow della risposta a OPTIONS.
	allow string
	// trace rispedisce la richiesta.
	trace bool
	// listing sono le directory con l'indice automatico.
	listing map[string]bool
	// paginaErrore e' il corpo del 404.
	paginaErrore string
	// securityTxt e' il corpo di /.well-known/security.txt ("" = 404).
	securityTxt string
	// rifiuta risponde con questo status al percorso indicato.
	rifiuta map[string]int
	// riflettiHost, se una GET alla home porta un host inoltrato, costruisce
	// un link assoluto con quell'host: simula il link di recupero password.
	riflettiHost bool

	mu     sync.Mutex
	metodi []string
}

func (s *sito) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.metodi = append(s.metodi, r.Method)
	s.mu.Unlock()
	if st, ok := s.rifiuta[r.URL.Path]; ok {
		w.WriteHeader(st)
		return
	}
	if o := r.Header.Get("Origin"); o != "" {
		switch {
		case s.riflettiOrigin:
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
		case s.wildcard:
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		if s.credenziali {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
	}
	switch r.Method {
	case http.MethodOptions:
		if s.allow != "" {
			w.Header().Set("Allow", s.allow)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodTrace:
		if !s.trace {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "message/http")
		fmt.Fprintf(w, "TRACE %s HTTP/1.1\r\n", r.URL.Path)
		for k, v := range r.Header {
			fmt.Fprintf(w, "%s: %s\r\n", k, strings.Join(v, ","))
		}
		return
	case http.MethodGet:
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch {
	case r.URL.Path == "/.well-known/security.txt":
		if s.securityTxt == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(s.securityTxt))
	case s.listing[r.URL.Path]:
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Index of %s</title></head><body><h1>Index of %s</h1><pre><a href="../">../</a>
<a href="backup.zip">backup.zip</a>
<a href="foto.jpg">foto.jpg</a></pre><hr>nginx/1.18.0</body></html>`, r.URL.Path, r.URL.Path)
	case r.URL.Path == "/" || r.URL.Path == "/app" || r.URL.Path == "/app/":
		w.Header().Set("Content-Type", "text/html")
		if s.riflettiHost {
			if h := hostInoltrato(r); h != "" {
				fmt.Fprintf(w, `<html><body><a href="https://%s/reset?token=abc">reset</a></body></html>`, h)
				return
			}
		}
		_, _ = w.Write([]byte("<html><body>home</body></html>"))
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(s.paginaErrore))
	}
}

func (s *sito) metodiRicevuti() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.metodi...)
}

func avvia(t *testing.T, s http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

func prova(ctx context.Context, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	var raw json.RawMessage
	if cfg != nil {
		raw, _ = json.Marshal(cfg)
	}
	return webmisconfig{}.Execute(ctx, plugincontract.Input{Config: raw, Data: dati})
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(context.Background(), cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return viaWire(t, out)
}

func viaWire(t *testing.T, out plugincontract.Output) plugincontract.Output {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindMisconfig {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["key"].(string)] = f
	}
	return m
}

func chiavi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

const traceback = `<html><body><h1>Internal error</h1><pre>Traceback (most recent call last):
  File "/srv/app/views.py", line 12, in handler
KeyError: 'x'</pre><address>Apache/2.4.41 (Ubuntu) Server at example.com Port 80</address></body></html>`

func malconfigurato() *sito {
	return &sito{
		riflettiOrigin: true, credenziali: true,
		allow:        "GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE",
		trace:        true,
		listing:      map[string]bool{"/uploads/": true, "/": false},
		paginaErrore: traceback,
		securityTxt:  "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n",
	}
}
