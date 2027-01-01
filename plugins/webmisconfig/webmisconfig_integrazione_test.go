package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestSitoMalconfigurato(t *testing.T) {
	s := malconfigurato()
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL}, nil)
	fs := perChiave(t, out)

	attesi := map[string]string{
		keyCORSRiflessa:               "high",
		keyCORSNull:                   "high",
		keyMetodi:                     "low",
		keyTrace:                      "medium",
		"directory-listing:/uploads/": "medium",
		keySecurityTxt:                "low",
		keyPaginaErrore:               "medium",
	}
	for k, sev := range attesi {
		f, ok := fs[k]
		if !ok {
			t.Errorf("manca il finding %s; trovati %v", k, chiavi(fs))
			continue
		}
		if f["severity"] != sev {
			t.Errorf("%s: severity %v, attesa %s", k, f["severity"], sev)
		}
		if f["asset"] != srv.URL {
			t.Errorf("%s: asset %v", k, f["asset"])
		}
	}
	if len(fs) != len(attesi) {
		t.Errorf("finding inattesi: %v", chiavi(fs))
	}

	ev := fs[keyMetodi]["evidence"].(map[string]any)
	if got := fmt.Sprint(ev["methods"]); got != "[DELETE PUT TRACE]" {
		t.Errorf("metodi = %s", got)
	}
	ev = fs[keyPaginaErrore]["evidence"].(map[string]any)
	if fmt.Sprint(ev["signatures"]) != "[python-traceback]" || fmt.Sprint(ev["versions"]) != "[Apache/2.4.41]" {
		t.Errorf("evidenze pagina di errore: %v", ev)
	}
	ev = fs["directory-listing:/uploads/"]["evidence"].(map[string]any)
	if fmt.Sprint(ev["entries"]) != "[backup.zip foto.jpg]" || ev["signature"] != "apache-nginx-autoindex" {
		t.Errorf("evidenze listing: %v", ev)
	}
	if ev := fs[keyCORSRiflessa]["evidence"].(map[string]any); ev["origin_sent"] != origineSonda || ev["vary_origin"] != true {
		t.Errorf("evidenze CORS: %v", ev)
	}

	// Mai metodi che scrivono.
	for _, m := range s.metodiRicevuti() {
		if m != http.MethodGet && m != http.MethodOptions && m != http.MethodTrace {
			t.Errorf("inviato il metodo %s", m)
		}
	}
	res := out.Data["result"].(map[string]any)
	if res["error"] != nil {
		t.Errorf("errore inatteso: %v", res["error"])
	}
	var righe struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &righe); err != nil || len(righe.Rows) == 0 {
		t.Fatalf("render: %v %s", err, out.Render)
	}
}

func TestSitoPulito(t *testing.T) {
	s := &sito{
		allow:        "GET, HEAD, POST, OPTIONS",
		paginaErrore: "<html><body>Pagina non trovata</body></html>",
		securityTxt:  "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n",
	}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL}, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("finding inattesi: %v", chiavi(fs))
	}
	res := out.Data["result"].(map[string]any)
	// baseline, 2 CORS, OPTIONS, TRACE, 9 directory, security.txt, 4 host-header.
	if res["requests"] != float64(19) {
		t.Errorf("richieste = %v", res["requests"])
	}
}

// Un solo controllo senza risposta (503) basta a non emettere findings.
func TestControlloSenzaRisposta(t *testing.T) {
	s := malconfigurato()
	s.rifiuta = map[string]int{"/.well-known/security.txt": http.StatusServiceUnavailable}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi con un controllo senza risposta")
	}
	res := out.Data["result"].(map[string]any)
	if !strings.Contains(fmt.Sprint(res["errors"]), "security-txt") {
		t.Errorf("errori = %v", res["errors"])
	}
}

func TestRedirect(t *testing.T) {
	altro := avvia(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}))
	mux := http.NewServeMux()
	mux.HandleFunc("/fuori", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, altro.URL+"/", http.StatusFound)
	})
	mux.HandleFunc("/dentro", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	})
	srv := avvia(t, mux)

	// Verso un'altra origine il redirect non si segue: il CORS dell'altro
	// sito non e' un finding di questo.
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL + "/fuori", "checks": []string{"cors"}, "follow_redirects": true}, nil))
	if len(fs) != 0 {
		t.Fatalf("redirect verso un'altra origine seguito: %v", chiavi(fs))
	}
	// Sulla stessa origine si segue, ma solo con follow_redirects.
	fs = perChiave(t, esegui(t, map[string]any{"url": srv.URL + "/dentro", "checks": []string{"cors"}, "follow_redirects": true}, nil))
	if fs[keyCORSRiflessa] == nil {
		t.Fatalf("redirect sulla stessa origine non seguito: %v", chiavi(fs))
	}
	fs = perChiave(t, esegui(t, map[string]any{"url": srv.URL + "/dentro", "checks": []string{"cors"}}, nil))
	if len(fs) != 0 {
		t.Fatalf("redirect seguito senza follow_redirects: %v", chiavi(fs))
	}
}

func TestURLDalNodoAMonte(t *testing.T) {
	srv := avvia(t, &sito{paginaErrore: "x", securityTxt: "Contact: mailto:a@b.c\n"})
	out := esegui(t, map[string]any{"url_path": "target.url"}, map[string]any{"url": map[string]any{"target": map[string]any{"url": srv.URL + "/app?token=SEGRETO"}}})
	res := out.Data["result"].(map[string]any)
	if res["url"] != srv.URL+"/app" {
		t.Fatalf("url = %v", res["url"])
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "SEGRETO") {
		t.Fatalf("la query della URL e' finita nell'output")
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; !ok {
		t.Fatalf("manca findings: %v", res)
	}
}

// Un server che risponde con l'indice a qualunque percorso: la baseline lo
// rivela e il listing non viene segnalato.
func TestListingSoft404(t *testing.T) {
	srv := avvia(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Index of /</title></html>`))
	}))
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"directory-listing"}}, nil)
	if fs := perChiave(t, out); len(fs) != 0 {
		t.Fatalf("finding inattesi: %v", chiavi(fs))
	}
	if !strings.Contains(string(out.Render), "inconclusive") {
		t.Errorf("atteso esito inconclusive: %s", out.Render)
	}
}

func TestIrraggiungibile(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	out := esegui(t, map[string]any{"url": u}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi per un sito irraggiungibile")
	}
	if res := out.Data["result"].(map[string]any); !strings.Contains(fmt.Sprint(res["error"]), "non raggiungibile") {
		t.Errorf("errore = %v", res["error"])
	}
}
