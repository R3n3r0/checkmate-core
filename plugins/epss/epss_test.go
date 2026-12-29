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
	"go-va-continous-scanner/plugins/manifestcheck"
	"go-va-continous-scanner/plugins/netguard"
)

type first struct {
	mu        sync.Mutex
	richieste []string
	falliscoN int // fallisce dalla richiesta N (1-based); 0 = mai
	punteggi  map[string]string
}

func (s *first) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.richieste = append(s.richieste, r.URL.Query().Get("cve"))
	n := len(s.richieste)
	s.mu.Unlock()
	if s.falliscoN > 0 && n >= s.falliscoN {
		w.WriteHeader(502)
		return
	}
	var data []string
	for _, c := range strings.Split(r.URL.Query().Get("cve"), ",") {
		if p, ok := s.punteggi[c]; ok {
			data = append(data, fmt.Sprintf(`{"cve":%q,"epss":%q,"percentile":"0.99","date":"2026-11-24"}`, c, p))
		}
	}
	fmt.Fprintf(w, `{"status":"OK","status-code":200,"total":%d,"data":[%s]}`, len(data), strings.Join(data, ","))
}

func prepara(t *testing.T, s *first) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLEPSS, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	limite.Azzera()
}

func cve(asset, id string, sev plugincontract.Severity) plugincontract.Finding {
	return plugincontract.Finding{Asset: asset, Kind: "cve", Key: id, Severity: sev, Title: id}
}

func esegui(t *testing.T, cfg map[string]any, fs []plugincontract.Finding) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := epss{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": plugincontract.FindingsData(fs)}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodifica(t *testing.T, v any) map[string]plugincontract.Finding {
	t.Helper()
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	json.Unmarshal(b, &fs)
	m := map[string]plugincontract.Finding{}
	for _, f := range fs {
		m[f.Asset+"|"+f.Key] = f
	}
	return m
}

func TestEPSSSoglia(t *testing.T) {
	s := &first{punteggi: map[string]string{"CVE-2024-0001": "0.91", "CVE-2024-0002": "0.012", "CVE-2024-0003": "0.5"}}
	prepara(t, s)
	in := []plugincontract.Finding{
		cve("a", "CVE-2024-0001", "medium"),
		cve("b", "CVE-2024-0001", "critical"),
		cve("a", "CVE-2024-0002", "low"),
		cve("a", "CVE-2024-0003", "low"),
		cve("a", "CVE-2024-0009", "medium"), // non nota a FIRST
		{Asset: "a", Kind: "open-port", Key: "tcp/22", Title: "x"},
	}
	out := esegui(t, nil, in)
	m := decodifica(t, out.Data["findings"])
	if len(m) != len(in) {
		t.Fatalf("passati %d su %d", len(m), len(in))
	}
	if f := m["a|CVE-2024-0001"]; f.Severity != "high" || f.Evidence["epss"].(map[string]any)["epss"] != 0.91 {
		t.Fatalf("0001: %+v", f)
	}
	if f := m["b|CVE-2024-0001"]; f.Severity != "critical" {
		t.Fatal("mai abbassare")
	}
	if f := m["a|CVE-2024-0002"]; f.Severity != "low" || f.Evidence["epss"] == nil {
		t.Fatalf("0002 sotto soglia: solo evidence, %+v", f)
	}
	if f := m["a|CVE-2024-0003"]; f.Severity != "high" {
		t.Fatal("0.5 e' pari alla soglia: >=")
	}
	if f := m["a|CVE-2024-0009"]; f.Evidence != nil {
		t.Fatal("CVE senza punteggio invariata")
	}
	if len(decodifica(t, out.Data["matched"])) != 3 {
		t.Fatal("matched: le tre oltre soglia")
	}
	if len(s.richieste) != 1 || s.richieste[0] != "CVE-2024-0001,CVE-2024-0002,CVE-2024-0003,CVE-2024-0009" {
		t.Fatalf("richieste: %v", s.richieste)
	}
}

func TestEPSSConfigurabile(t *testing.T) {
	prepara(t, &first{punteggi: map[string]string{"CVE-2024-0002": "0.2"}})
	out := esegui(t, map[string]any{"threshold": 0.1, "severity": "critical"}, []plugincontract.Finding{cve("a", "CVE-2024-0002", "low")})
	if decodifica(t, out.Data["findings"])["a|CVE-2024-0002"].Severity != "critical" {
		t.Fatal("soglia e gravita' configurabili")
	}
	out = esegui(t, map[string]any{"threshold": 0.9, "percentile_threshold": 0.95}, []plugincontract.Finding{cve("a", "CVE-2024-0002", "low")})
	if decodifica(t, out.Data["findings"])["a|CVE-2024-0002"].Severity != "high" {
		t.Fatal("soglia di percentile")
	}
}

func TestEPSSBlocchiEFallimentoParziale(t *testing.T) {
	punteggi := map[string]string{}
	var in []plugincontract.Finding
	for i := 0; i < 250; i++ {
		id := fmt.Sprintf("CVE-2024-%04d", 1000+i)
		punteggi[id] = "0.01"
		in = append(in, cve("a", id, "medium"))
	}
	s := &first{punteggi: punteggi}
	prepara(t, s)
	out := esegui(t, nil, in)
	if len(s.richieste) != 3 {
		t.Fatalf("attesi 3 blocchi, %d", len(s.richieste))
	}
	if _, ok := out.Data["findings"]; !ok {
		t.Fatal("findings atteso")
	}
	// Il terzo blocco fallisce: niente findings, tutto su unchecked.
	s2 := &first{punteggi: punteggi, falliscoN: 3}
	prepara(t, s2)
	out = esegui(t, nil, in)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("controllo parziale: findings non va emesso")
	}
	if len(decodifica(t, out.Data["unchecked"])) != 250 {
		t.Fatal("unchecked con tutti i finding")
	}
}

func TestEPSSErrori(t *testing.T) {
	prepara(t, &first{})
	for _, cfg := range []map[string]any{{"threshold": 1.5}, {"threshold": -1}, {"percentile_threshold": 2}, {"severity": "x"}, {"max_cves": 9999}, {"timeout_ms": 130000}, {"api": 1}} {
		b, _ := json.Marshal(cfg)
		if _, err := (epss{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": []any{}}}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
	b, _ := json.Marshal(map[string]any{"max_cves": 1})
	in := plugincontract.FindingsData([]plugincontract.Finding{cve("a", "CVE-2024-0001", "low"), cve("a", "CVE-2024-0002", "low")})
	if _, err := (epss{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"findings": in}}); err == nil {
		t.Fatal("oltre max_cves atteso errore")
	}
}

func TestEPSSRispostaNonValida(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"OK","data":[{"cve":"CVE-2024-0001","epss":"7","percentile":"0.1"}]}`))
	}))
	defer srv.Close()
	t.Setenv(EnvURLEPSS, srv.URL)
	limite.Azzera()
	out := esegui(t, nil, []plugincontract.Finding{cve("a", "CVE-2024-0001", "low")})
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("epss fuori scala: niente findings")
	}
}

// Gli esempi passano da leggiConfig, la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, epss{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
