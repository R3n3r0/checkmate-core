package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func TestSubdomainsBase(t *testing.T) {
	q := prepara(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(rispostaCrt)) })
	out, err := esegui(t, map[string]any{"domain": "Esempio.IT.", "exclude_expired": true}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(*q, "q=%25.esempio.it") || !strings.Contains(*q, "output=json") || !strings.Contains(*q, "exclude=expired") {
		t.Fatalf("query: %s", *q)
	}
	attesi := []any{"api.esempio.it", "esempio.it", "www.esempio.it"}
	if len(out.Items) != 3 || out.ItemsPort != "subdomain" {
		t.Fatalf("items: %v porta %q", out.Items, out.ItemsPort)
	}
	for i, n := range attesi {
		if out.Items[i] != n {
			t.Errorf("item %d: %v, atteso %v", i, out.Items[i], n)
		}
	}
	righe := out.Data["subdomains"].([]map[string]any)
	www := righe[2]
	if www["certificates"] != 2 || www["first_seen"] != "2022-06-01T00:00:00" || www["last_not_after"] != "2023-04-01T00:00:00" {
		t.Errorf("www: %+v", www)
	}
	if _, ok := www["resolved"]; ok {
		t.Error("senza resolve non c'e' resolved")
	}
	fs := out.Data[plugincontract.FindingsPort].([]any)
	if len(fs) != 3 {
		t.Fatalf("finding: %v", fs)
	}
	f := fs[0].(map[string]any)
	if f["kind"] != "subdomain" || f["key"] != "api.esempio.it" || f["severity"] != "info" || f["asset"] != "esempio.it" {
		t.Errorf("finding: %+v", f)
	}
	if out.Data["count"] != 3 {
		t.Errorf("count: %v", out.Data["count"])
	}
}

func TestSubdomainsSenzaIterazioneEDaMonte(t *testing.T) {
	prepara(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(rispostaCrt)) })
	out, err := esegui(t, map[string]any{"iterate": false, "domain_path": "dominio"}, map[string]any{"domain": map[string]any{"dominio": "esempio.it"}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Items != nil {
		t.Fatal("con iterate=false niente Items")
	}
	if _, err := esegui(t, map[string]any{}, map[string]any{"domain": map[string]any{"dominio": "esempio.it"}}); err == nil {
		t.Fatal("un oggetto senza domain_path doveva essere rifiutato")
	}
}

func TestSubdomainsRisoluzione(t *testing.T) {
	prepara(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(rispostaCrt)) })
	var inVolo, picco int32
	risolvi = func(ctx context.Context, nome string) ([]string, error) {
		n := atomic.AddInt32(&inVolo, 1)
		for {
			p := atomic.LoadInt32(&picco)
			if n <= p || atomic.CompareAndSwapInt32(&picco, p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inVolo, -1)
		if nome == "api.esempio.it" {
			return nil, errors.New("NXDOMAIN")
		}
		return []string{"192.0.2.2", "192.0.2.1"}, nil
	}
	out, err := esegui(t, map[string]any{"domain": "esempio.it", "resolve": true, "concurrency": 2}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if picco > 2 {
		t.Errorf("concorrenza superata: %d", picco)
	}
	righe := out.Data["subdomains"].([]map[string]any)
	if righe[0]["resolved"] != false || len(righe[0]["addresses"].([]string)) != 0 {
		t.Errorf("api: %+v", righe[0])
	}
	if righe[1]["resolved"] != true || righe[1]["addresses"].([]string)[0] != "192.0.2.1" {
		t.Errorf("esempio.it: %+v", righe[1])
	}
}

func TestSubdomainsTetto(t *testing.T) {
	prepara(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(rispostaCrt)) })
	out, err := esegui(t, map[string]any{"domain": "esempio.it", "max_results": 2}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("items: %v", out.Items)
	}
	if w := out.Data["warnings"].([]string); len(w) != 1 || !strings.Contains(w[0], "1 sottodomini oltre") {
		t.Errorf("avvisi: %v", w)
	}
}

func TestSubdomainsRispostaTroncata(t *testing.T) {
	prepara(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"name_value":"a.esempio.it"},`))
		voce := []byte(`{"name_value":"b.esempio.it","issuer_name":"` + strings.Repeat("x", 1<<20) + `"},`)
		for i := 0; i < (maxRispostaCrtSh>>20)+2; i++ {
			w.Write(voce)
		}
	})
	out, err := esegui(t, map[string]any{"domain": "esempio.it"}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(out.Items) != 2 {
		t.Fatalf("attesi i nomi letti prima del tetto: %v", out.Items)
	}
	if w := out.Data["warnings"].([]string); len(w) != 1 || !strings.Contains(w[0], "parziale") {
		t.Errorf("avvisi: %v", w)
	}
}

func TestSubdomainsErrori(t *testing.T) {
	prepara(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	if _, err := esegui(t, map[string]any{"domain": "esempio.it"}, nil); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("atteso errore 502: %v", err)
	}
	for _, d := range []string{"", "localhost", "*.esempio.it", "10.0.0.1", "esempio..it", "-a.it", "a_b.it", "esempio.it/x", "esempio.it&output=html", strings.Repeat("a", 64) + ".it"} {
		if _, err := esegui(t, map[string]any{"domain": d}, nil); err == nil {
			t.Errorf("dominio %q accettato", d)
		}
	}
	for nome, cfg := range map[string]map[string]any{
		"concorrenza": {"domain": "esempio.it", "concurrency": 500},
		"risultati":   {"domain": "esempio.it", "max_results": 5000},
		"timeout":     {"domain": "esempio.it", "timeout_ms": 300000},
	} {
		if _, err := esegui(t, cfg, nil); err == nil {
			t.Errorf("%s: atteso errore", nome)
		}
	}
	prepara(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"error":"x"}`)) })
	if _, err := esegui(t, map[string]any{"domain": "esempio.it"}, nil); err == nil {
		t.Error("risposta non lista accettata")
	}
}
