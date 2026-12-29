package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tokenProva = "s3greto-di-prova-42"

// server registra l'ultima richiesta e rimanda indietro gli header ricevuti,
// come un servizio di echo: il token non deve tornare nello storico.
func serverEco(t *testing.T) (*httptest.Server, *http.Request) {
	t.Helper()
	vista := &http.Request{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*vista = *r.Clone(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": r.Header.Get("Authorization"), "key": r.Header.Get("X-Api-Key"), "query": r.URL.RawQuery,
		})
	}))
	t.Cleanup(srv.Close)
	return srv, vista
}

func conSegreto(t *testing.T, legame string) {
	t.Helper()
	t.Setenv("CMDB_TOKEN", tokenProva)
	t.Setenv(EnvLegami, legame)
}

func TestSegretoBearerLegatoAllHost(t *testing.T) {
	srv, vista := serverEco(t)
	conSegreto(t, "ALTRO@example.com, CMDB_TOKEN@127.0.0.1")
	out, err := esegui(t, map[string]any{"url": srv.URL + "/api", "method": "GET",
		"bearer_token_env": "CMDB_TOKEN", "allow_insecure_http": true}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := vista.Header.Get("Authorization"); got != "Bearer "+tokenProva {
		t.Fatalf("Authorization = %q", got)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), tokenProva) {
		t.Fatalf("il token ricompare nell'uscita: %s", b)
	}
	if !strings.Contains(string(b), "[oscurato]") {
		t.Fatalf("l'eco del token andava oscurato: %s", b)
	}
}

func TestSegretoSenzaLegameNonParte(t *testing.T) {
	chiamato := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { chiamato = true }))
	defer srv.Close()
	for _, legame := range []string{"", "CMDB_TOKEN@attaccante.example", "ALTRO@127.0.0.1", "CMDB_TOKEN"} {
		conSegreto(t, legame)
		_, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET",
			"bearer_token_env": "CMDB_TOKEN", "allow_insecure_http": true}, nil)
		if err == nil || !strings.Contains(err.Error(), EnvLegami) {
			t.Fatalf("legame %q: atteso un errore su %s, ottenuto %v", legame, EnvLegami, err)
		}
		if strings.Contains(err.Error(), tokenProva) {
			t.Fatalf("il token nell'errore: %v", err)
		}
	}
	if chiamato {
		t.Fatal("senza legame la richiesta non deve partire")
	}
}

func TestSegretoRichiedeHTTPS(t *testing.T) {
	srv, _ := serverEco(t)
	conSegreto(t, "CMDB_TOKEN@127.0.0.1")
	_, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET", "bearer_token_env": "CMDB_TOKEN"}, nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("atteso il rifiuto di http con un segreto, ottenuto %v", err)
	}
}

func TestSegretoNonSegueRedirect(t *testing.T) {
	altro := false
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { altro = true }))
	defer dest.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+"/raccolta", http.StatusFound)
	}))
	defer srv.Close()
	conSegreto(t, "CMDB_TOKEN@127.0.0.1")
	_, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET",
		"bearer_token_env": "CMDB_TOKEN", "allow_insecure_http": true}, nil)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("atteso l'errore sul redirect, ottenuto %v", err)
	}
	if altro {
		t.Fatal("il redirect non va seguito con un segreto")
	}
}

func TestSegretoHeaderEQuery(t *testing.T) {
	srv, vista := serverEco(t)
	conSegreto(t, "CMDB_TOKEN@127.0.0.1,QK@127.0.0.1")
	t.Setenv("QK", "chiave/query+1")
	out, err := esegui(t, map[string]any{"url": srv.URL + "/x?fmt=json", "method": "GET", "allow_insecure_http": true,
		"secret_headers": map[string]any{"X-Api-Key": "CMDB_TOKEN"}, "secret_query": map[string]any{"key": "QK"}}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if vista.Header.Get("X-Api-Key") != tokenProva || vista.URL.Query().Get("key") != "chiave/query+1" || vista.URL.Query().Get("fmt") != "json" {
		t.Fatalf("richiesta inattesa: header %q, query %q", vista.Header.Get("X-Api-Key"), vista.URL.RawQuery)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), tokenProva) || strings.Contains(string(b), "chiave%2Fquery%2B1") {
		t.Fatalf("un segreto ricompare nell'uscita: %s", b)
	}
}

func TestSegretoConfigRifiutata(t *testing.T) {
	conSegreto(t, "CMDB_TOKEN@127.0.0.1")
	casi := map[string]map[string]any{
		"valore al posto del nome": {"url": "https://127.0.0.1/", "bearer_token_env": "Bearer abc.def"},
		"variabile vuota":          {"url": "https://127.0.0.1/", "bearer_token_env": "NON_IMPOSTATA"},
		"bearer e basic":           {"url": "https://127.0.0.1/", "bearer_token_env": "CMDB_TOKEN", "basic_user": "u", "basic_password_env": "CMDB_TOKEN"},
		"authorization doppio":     {"url": "https://127.0.0.1/", "bearer_token_env": "CMDB_TOKEN", "headers": map[string]any{"authorization": "x"}},
		"credenziali nella url":    {"url": "https://u:p@127.0.0.1/", "bearer_token_env": "CMDB_TOKEN"},
		"query gia' nella url":     {"url": "https://127.0.0.1/?key=1", "secret_query": map[string]any{"key": "CMDB_TOKEN"}},
		"campo sconosciuto":        {"url": "https://127.0.0.1/", "token": "abc"},
		"header con a capo":        {"url": "https://127.0.0.1/", "headers": map[string]any{"X-A": "a\r\nX-B: b"}},
		"metodo":                   {"url": "https://127.0.0.1/", "method": "TRACE"},
		"schema":                   {"url": "file:///etc/passwd"},
	}
	for nome, cfg := range casi {
		b, _ := json.Marshal(cfg)
		_, err := leggiConfig(b)
		if err == nil {
			t.Errorf("%s: config accettata", nome)
			continue
		}
		if strings.Contains(err.Error(), tokenProva) {
			t.Errorf("%s: il token nell'errore: %v", nome, err)
		}
	}
}

func TestSegretoBasic(t *testing.T) {
	srv, vista := serverEco(t)
	conSegreto(t, "CMDB_TOKEN@127.0.0.1")
	if _, err := esegui(t, map[string]any{"url": srv.URL, "method": "GET", "allow_insecure_http": true,
		"basic_user": "lettore", "basic_password_env": "CMDB_TOKEN"}, nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	u, p, ok := vista.BasicAuth()
	if !ok || u != "lettore" || p != tokenProva {
		t.Fatalf("basic auth = %q %q %v", u, p, ok)
	}
}

func TestLegatoAllHost(t *testing.T) {
	t.Setenv(EnvLegami, " A@Example.com. , B@10.0.0.1,malformata")
	if LegatoAllHost("A", "example.com") != nil || LegatoAllHost("B", "10.0.0.1") != nil {
		t.Fatal("legami validi rifiutati")
	}
	if LegatoAllHost("A", "sub.example.com") == nil || LegatoAllHost("B", "example.com") == nil || LegatoAllHost("malformata", "") == nil {
		t.Fatal("legame accettato fuori dall'host")
	}
}
