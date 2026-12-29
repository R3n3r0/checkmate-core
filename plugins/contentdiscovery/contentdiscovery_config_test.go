package main

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
	"go-va-continous-scanner/plugins/netguard"
)

func TestRicorsione(t *testing.T) {
	s := nascosto()
	s.risorse["/admin/backup.zip"] = risorsa{corpo: "PK\x03\x04"}
	s.risorse["/admin/old/"] = risorsa{corpo: "<html>vecchio</html>"}
	s.risorse["/admin/old/.env"] = risorsa{corpo: "SEGRETO=1"}
	srv := avvia(t, s)
	parole := []string{"admin/", "backup.zip", "old/", ".env"}
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": parole, "recursion_depth": 1}, nil)
	f := perChiave(t, out)
	if _, ok := f["/admin/backup.zip"]; !ok {
		t.Fatalf("manca /admin/backup.zip: %v", chiavi(f))
	}
	if ev := f["/admin/backup.zip"]["evidence"].(map[string]any); ev["depth"] != float64(1) {
		t.Errorf("profondità: %v", ev)
	}
	// Un solo livello: /admin/old/ si trova, il suo contenuto no.
	if _, ok := f["/admin/old/.env"]; ok {
		t.Error("oltre recursion_depth")
	}
	out = esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": parole, "recursion_depth": 2}, nil)
	if _, ok := perChiave(t, out)["/admin/old/.env"]; !ok {
		t.Error("con due livelli manca /admin/old/.env")
	}
}

func TestEstensioni(t *testing.T) {
	s := &sito{risorse: map[string]risorsa{"/report.pdf": {corpo: "%PDF-1.7"}, "/index.php": {corpo: "<?php"}}}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": []string{"report", "index"}, "extensions": []string{".pdf", "php"}}, nil)
	if got := chiavi(perChiave(t, out)); !slices.Equal(got, []string{"/index.php", "/report.pdf"}) {
		t.Fatalf("trovati %v", got)
	}
}

func TestCategorieEEsclusioni(t *testing.T) {
	srv := avvia(t, nascosto())
	out := esegui(t, map[string]any{"url": srv.URL, "categories": []string{"config", "backup"}, "exclude": []string{"/backup"}}, nil)
	if got := chiavi(perChiave(t, out)); !slices.Equal(got, []string{"/.env"}) {
		t.Fatalf("trovati %v", got)
	}
}

func TestBasePath(t *testing.T) {
	s := &sito{risorse: map[string]risorsa{"/app/.env": {corpo: "X=1"}, "/.env": {corpo: "Y=2"}}}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL + "/app/", "wordlist": "none", "words": []string{".env"}}, nil)
	f := perChiave(t, out)
	if got := chiavi(f); !slices.Equal(got, []string{"/.env"}) {
		t.Fatalf("trovati %v", got)
	}
	if f["/.env"]["asset"] != srv.URL+"/app" {
		t.Errorf("asset = %v", f["/.env"]["asset"])
	}
}

func TestURLDalDatoConKnown(t *testing.T) {
	srv := avvia(t, nascosto())
	out := esegui(t, map[string]any{"wordlist": "none", "words": []string{".env", "about"}}, map[string]any{
		"url": srv.URL, "known": []any{srv.URL + "/about"},
	})
	if got := chiavi(perChiave(t, out)); !slices.Equal(got, []string{"/.env"}) {
		t.Fatalf("trovati %v", got)
	}
	// Solo known collegato: non si prende per URL.
	raw, _ := json.Marshal(map[string]any{"wordlist": "none", "words": []string{".env"}})
	_, err := contentdiscovery{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: map[string]any{"known": srv.URL}})
	if err == nil || !strings.Contains(err.Error(), "URL mancante") {
		t.Fatalf("err = %v", err)
	}
}

func TestIrraggiungibile(t *testing.T) {
	srv := avvia(t, &sito{})
	u := srv.URL
	srv.Close()
	out := esegui(t, map[string]any{"url": u, "wordlist": "none", "words": []string{".env"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("irraggiungibile: niente findings")
	}
	if e, _ := risultato(out)["error"].(string); !strings.Contains(e, "non raggiungibile") {
		t.Fatalf("errore = %q", e)
	}
}

func TestNetguard(t *testing.T) {
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	srv := avvia(t, nascosto())
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": []string{".env"}}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("bloccato da netguard: niente findings")
	}
	if e, _ := risultato(out)["error"].(string); !strings.Contains(e, "netguard") {
		t.Fatalf("errore = %q", e)
	}
}

func TestConfigNonValide(t *testing.T) {
	for _, cfg := range []map[string]any{
		{"rate_limit": 1000},
		{"concurrency": 50},
		{"max_requests": 100000},
		{"recursion_depth": 9},
		{"timeout_ms": 9999999},
		{"wordlist": "enorme"},
		{"wordlist": "none"},
		{"categories": []string{"segreti"}},
		{"words": []string{"/assoluta"}},
		{"words": []string{"../su"}},
		{"words": []string{"https://altro.example/"}},
		{"extensions": []string{"p/hp"}},
		{"exclude": []string{"senza-barra"}},
		{"sconosciuto": true},
	} {
		cfg["url"] = "https://example.com"
		raw, _ := json.Marshal(cfg)
		if _, err := (contentdiscovery{}).Execute(context.Background(), plugincontract.Input{Config: raw}); err == nil {
			t.Errorf("config %v accettata", cfg)
		}
	}
}

func TestSimileEBloccato(t *testing.T) {
	base := Impronta{Status: 200, Lunghezza: 1000, Parole: 150, Righe: 20}
	if !Simile(Impronta{Status: 200, Lunghezza: 1015, Parole: 151, Righe: 20}, base) {
		t.Error("stessa pagina con lunghezza vicina")
	}
	if Simile(Impronta{Status: 200, Lunghezza: 3000, Parole: 400, Righe: 50}, base) {
		t.Error("pagina diversa")
	}
	if Simile(Impronta{Status: 403, Lunghezza: 1000}, base) {
		t.Error("status diverso")
	}
	r := &Risposta{Status: 403, Header: http.Header{"Server": {"cloudflare"}}, Corpo: []byte("<title>Attention Required! | Cloudflare</title>")}
	if !Bloccato(r) {
		t.Error("pagina di blocco di Cloudflare")
	}
	if Bloccato(&Risposta{Status: 403, Header: http.Header{"Server": {"nginx"}}, Corpo: []byte("Forbidden")}) {
		t.Error("un 403 normale non è un blocco")
	}
}

func TestManifest(t *testing.T) {
	m := contentdiscovery{}.Manifest()
	if m.Name != "content-discovery" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, contentdiscovery{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if _, err := scegliVoci(cfg); err != nil {
			return err
		}
		_, err = NormalizzaURL(cfg.URL)
		return err
	})
}
