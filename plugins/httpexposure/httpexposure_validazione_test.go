package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"url": "http://x", "concurrency": 11},
		{"url": "http://x", "concurrency": -1},
		{"url": "http://x", "timeout_ms": 120001},
		{"url": "http://x", "delay_ms": 10001},
		{"url": "http://x", "checks": []string{"/etc/passwd"}},
		{"url": "http://x", "sconosciuto": 1},
		{"url": "ftp://x"},
		{"url": "http://"},
		{"url": "http://x/" + strings.Repeat("a", 5000)},
		{},
	}
	for _, c := range casi {
		if _, err := prova(c, nil); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	if _, err := prova(map[string]any{}, map[string]any{"url": 42}); err == nil {
		t.Error("URL non stringa: atteso errore")
	}
}

func TestRiconoscitori(t *testing.T) {
	r := func(corpo, tipo string) *Risposta {
		h := http.Header{}
		if tipo != "" {
			h.Set("Content-Type", tipo)
		}
		return &Risposta{Status: 200, Header: h, Corpo: []byte(corpo), Lunghezza: int64(len(corpo))}
	}
	if ok, _ := riconosciGitHEAD(r("0123456789abcdef0123456789abcdef01234567\n", "")); !ok {
		t.Error("HEAD staccato non riconosciuto")
	}
	if ok, _ := riconosciGitHEAD(r("<html>ref: refs/heads/main</html>", "text/html")); ok {
		t.Error("HTML scambiato per .git/HEAD")
	}
	if ok, _ := riconosciEnv(r("<html><body>KEY=1</body></html>", "")); ok {
		t.Error("HTML scambiato per .env")
	}
	if ok, _ := riconosciEnv(r("testo qualunque\naltro testo\nA=1\n", "text/plain")); ok {
		t.Error("una riga su tre non basta per un .env")
	}
	if ok, ev := riconosciSVN(r("10\n\ndir\n123\n", "")); !ok || ev["format"] != 10 {
		t.Error("formato svn 1.6 non riconosciuto")
	}
	if ok, _ := riconosciSVN(r("200 OK\n", "")); ok {
		t.Error("testo scambiato per .svn/entries")
	}
	if ok, _ := riconosciSpecifica(r(`{"info":{"title":"x"}}`, "application/json")); ok {
		t.Error("JSON senza openapi/swagger scambiato per una specifica")
	}
	vuoto := &Risposta{Status: 200, Header: http.Header{"Content-Type": {"application/zip"}}, Lunghezza: 0}
	if ok, _ := binario(false, "application/zip")(vuoto); ok {
		t.Error("archivio vuoto segnalato")
	}
	testo := &Risposta{Status: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Lunghezza: 10}
	if ok, _ := binario(false, "text/plain")(testo); ok {
		t.Error("text/plain ammesso dove non doveva")
	}
}

func TestCtxAnnullato(t *testing.T) {
	srv := avvia(t, &sito{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"url": srv.URL})
	out, err := httpexposure{}.Execute(ctx, plugincontract.Input{Config: raw})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con il contesto annullato niente findings")
	}
}

func TestFindingNormalizzati(t *testing.T) {
	srv := avvia(t, &sito{risorse: esposto()})
	out, err := prova(map[string]any{"url": srv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range out.Data[plugincontract.FindingsPort].([]any) {
		m := v.(map[string]any)
		f := plugincontract.Finding{Asset: m["asset"].(string), Kind: m["kind"].(string), Key: m["key"].(string), Severity: plugincontract.Severity(m["severity"].(string)), Title: m["title"].(string)}
		if !f.Normalize() {
			t.Errorf("finding non valido: %v", m)
		}
	}
}

// Gli esempi passano dagli stessi controlli di Execute: leggiConfig (limiti),
// scegliControlli (percorsi del catalogo) e, se c'è, NormalizzaURL.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, httpexposure{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if _, err := scegliControlli(cfg.Checks); err != nil {
			return err
		}
		if u := strings.TrimSpace(cfg.URL); u != "" {
			_, err = NormalizzaURL(u)
		}
		return err
	})
}
