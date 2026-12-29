package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestKEVCache(t *testing.T) {
	s := prepara(t)
	esegui(t, nil, plugincontract.FindingsData(ingresso))
	esegui(t, nil, plugincontract.FindingsData(ingresso))
	if n := s.richieste.Load(); n != 1 {
		t.Fatalf("attesa una sola richiesta, %d", n)
	}
	// Scaduta: si riscarica; se fallisce si usa la copia vecchia.
	base := time.Now()
	adesso = func() time.Time { return base.Add(7 * time.Hour) }
	s.status.Store(500)
	out := esegui(t, nil, plugincontract.FindingsData(ingresso))
	if s.richieste.Load() != 2 {
		t.Fatal("la copia scaduta va rinfrescata")
	}
	if _, ok := out.Data["findings"]; !ok {
		t.Fatal("con una copia recente findings va emesso")
	}
	if sm := out.Data["summary"].(map[string]any); sm["warnings"] == nil {
		t.Fatal("manca l'avviso sulla copia vecchia")
	}
	// Troppo vecchia: niente findings.
	adesso = func() time.Time { return base.Add(8 * 24 * time.Hour) }
	out = esegui(t, nil, plugincontract.FindingsData(ingresso))
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("copia oltre 7 giorni: findings non va emesso")
	}
}

func TestKEVSenzaCVENonScarica(t *testing.T) {
	s := prepara(t)
	out := esegui(t, nil, plugincontract.FindingsData(ingresso[2:3]))
	if s.richieste.Load() != 0 {
		t.Fatal("senza CVE il catalogo non serve")
	}
	if fs := decodifica(t, out.Data["findings"]); len(fs) != 1 {
		t.Fatal("il finding va passato")
	}
	// Lista vuota: il nodo a monte ha guardato, findings vuota.
	out = esegui(t, nil, []any{})
	if fs, ok := out.Data["findings"].([]any); !ok || len(fs) != 0 {
		t.Fatalf("attesa lista vuota, %#v", out.Data["findings"])
	}
}

func TestKEVErrori(t *testing.T) {
	prepara(t)
	for _, cfg := range []map[string]any{
		{"severity": "urgente"}, {"cache_ttl_minutes": 5000}, {"timeout_ms": 999999}, {"sconosciuto": 1},
	} {
		b, _ := json.Marshal(cfg)
		if _, err := (kevcheck{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": []any{}}}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
	if _, err := (kevcheck{}).Execute(context.Background(), plugincontract.Input{}); err == nil || !strings.Contains(err.Error(), "nessun finding") {
		t.Fatalf("senza ingresso: %v", err)
	}
}

func TestKEVTettoDimensione(t *testing.T) {
	prepara(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[`))
		pezzo := []byte(`{"cveID":"CVE-2024-0001","notes":"` + strings.Repeat("x", 1<<20) + `"},`)
		for i := 0; i < 40; i++ {
			w.Write(pezzo)
		}
	}))
	defer srv.Close()
	t.Setenv(EnvURLKEV, srv.URL)
	out := esegui(t, nil, plugincontract.FindingsData(ingresso))
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("un catalogo oltre il tetto non va usato")
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, kevcheck{}.Manifest(), func(c config) error {
		_, _, _, err := opzioni(c)
		return err
	})
}
