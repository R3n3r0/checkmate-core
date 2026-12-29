package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValida(t *testing.T) {
	casi := []map[string]any{
		{"url": "https://x", "sconosciuto": 1},
		{"url": "https://x", "checks": []string{"cors", "put"}},
		{"url": "https://x", "timeout_ms": 200000},
		{"url": "https://x", "timeout_ms": -1},
		{"url": "https://x", "delay_ms": 20000},
		{"url": "ftp://x"},
		{"url": "https://"},
		{"url": "https://" + strings.Repeat("a", 5000)},
		{},
	}
	for _, c := range casi {
		if _, err := prova(context.Background(), c, nil); err == nil {
			t.Errorf("config %v accettata", c)
		}
	}
	if _, err := prova(context.Background(), map[string]any{}, map[string]any{"url": 42}); err == nil {
		t.Errorf("URL non stringa accettata")
	}
}

func TestContestoAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prova(ctx, map[string]any{"url": "https://example.com"}, nil); err == nil {
		t.Fatalf("atteso un errore con il contesto annullato")
	}
}

func TestTimeoutTotale(t *testing.T) {
	srv := avvia(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	inizio := time.Now()
	out := esegui(t, map[string]any{"url": srv.URL, "timeout_ms": 300}, nil)
	if time.Since(inizio) > 3*time.Second {
		t.Fatalf("timeout non rispettato: %v", time.Since(inizio))
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatalf("findings emessi dopo un timeout")
	}
}

func TestManifest(t *testing.T) {
	m := webmisconfig{}.Manifest()
	if m.APIVersion != plugincontract.APIVersion || m.Name != "web-misconfig" {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
	trovato := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			trovato = true
		}
	}
	if !trovato {
		t.Fatalf("manca la porta findings")
	}
}

// Gli esempi passano dagli stessi controlli di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, webmisconfig{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		if _, err := scegliGruppi(cfg.Checks); err != nil {
			return err
		}
		if u := strings.TrimSpace(cfg.URL); u != "" {
			_, err = NormalizzaURL(u)
		}
		return err
	})
}
