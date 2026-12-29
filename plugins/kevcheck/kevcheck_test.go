package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

const catalogoFinto = `{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.11.20","dateReleased":"2026-11-20T15:00:00.000Z","count":2,
"vulnerabilities":[
 {"cveID":"CVE-2024-6387","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH regreSSHion","dateAdded":"2024-07-10","shortDescription":"race","requiredAction":"Apply mitigations per vendor instructions.","dueDate":"2024-07-31","knownRansomwareCampaignUse":"Unknown","notes":"https://www.openssh.com/txt/release-9.8 ; https://nvd.nist.gov/vuln/detail/CVE-2024-6387","cwes":["CWE-364"]},
 {"cveID":"CVE-2021-41773","vendorProject":"Apache","product":"HTTP Server","vulnerabilityName":"Path traversal","dateAdded":"2021-11-03","requiredAction":"Apply updates","dueDate":"2021-11-17","knownRansomwareCampaignUse":"Known","notes":""},
 {"cveID":"not-a-cve","vendorProject":"x"}
]}`

type server struct {
	richieste atomic.Int32
	status    atomic.Int32
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.richieste.Add(1)
	if st := s.status.Load(); st != 0 {
		w.WriteHeader(int(st))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(catalogoFinto))
}

func prepara(t *testing.T) *server {
	t.Helper()
	s := &server{}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLKEV, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	muCache.Lock()
	cache = map[string]*catalogo{}
	muCache.Unlock()
	adesso = time.Now
	t.Cleanup(func() { adesso = time.Now })
	return s
}

var ingresso = []plugincontract.Finding{
	{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "OpenSSH 8.2p1: CVE-2024-6387 (8.1)", Port: 22, Protocol: "tcp",
		Evidence: map[string]any{"cvss": 8.1}, References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}},
	{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2008-3844", Severity: "high", Title: "OpenSSH: CVE-2008-3844"},
	{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Severity: "info", Title: "22/tcp aperta"},
	{Asset: "web", Kind: "package-vuln", Key: "Debian/apache2/CVE-2021-41773", Severity: "critical", Title: "apache2"},
}

func esegui(t *testing.T, cfg map[string]any, fs any) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	dati := map[string]any{}
	if fs != nil {
		dati["findings"] = fs
	}
	out, err := kevcheck{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodifica(t *testing.T, v any) []plugincontract.Finding {
	t.Helper()
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	if err := json.Unmarshal(b, &fs); err != nil {
		t.Fatal(err)
	}
	return fs
}

func perKey(fs []plugincontract.Finding) map[string]plugincontract.Finding {
	m := map[string]plugincontract.Finding{}
	for _, f := range fs {
		m[f.Key] = f
	}
	return m
}

func TestKEVArricchisceEPassaTutto(t *testing.T) {
	prepara(t)
	out := esegui(t, nil, plugincontract.FindingsData(ingresso))
	fs := decodifica(t, out.Data["findings"])
	if len(fs) != len(ingresso) {
		t.Fatalf("attesi %d finding passati, ottenuti %d", len(ingresso), len(fs))
	}
	m := perKey(fs)
	f := m["CVE-2024-6387"]
	if f.Severity != "critical" {
		t.Fatalf("gravita' attesa critical, ottenuta %s", f.Severity)
	}
	if f.Fingerprint() != ingresso[0].Fingerprint() || f.Title != ingresso[0].Title || f.Port != 22 {
		t.Fatal("impronta, titolo o porta cambiati")
	}
	kev, ok := f.Evidence["kev"].(map[string]any)
	if !ok || kev["dateAdded"] != "2024-07-10" || kev["dueDate"] != "2024-07-31" || kev["knownRansomwareCampaignUse"] != "Unknown" || kev["requiredAction"] == "" {
		t.Fatalf("evidence kev: %#v", f.Evidence)
	}
	if f.Evidence["cvss"] != 8.1 {
		t.Fatal("l'evidence a monte va conservata")
	}
	if len(f.References) < 2 || f.References[0] != "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" {
		t.Fatalf("references: %v", f.References)
	}
	// Non nel KEV: invariato.
	if g := m["CVE-2008-3844"]; g.Severity != "high" || g.Evidence != nil {
		t.Fatalf("finding fuori dal KEV modificato: %+v", g)
	}
	if g := m["tcp/22"]; g.Severity != "info" {
		t.Fatal("finding non CVE modificato")
	}
	// package-vuln: CVE nell'ultimo segmento; gia' critical, resta tale.
	if g := m["Debian/apache2/CVE-2021-41773"]; g.Evidence["kev"] == nil || g.Severity != "critical" {
		t.Fatalf("package-vuln non arricchito: %+v", g)
	}
	matched := decodifica(t, out.Data["matched"])
	if len(matched) != 2 {
		t.Fatalf("matched: %d", len(matched))
	}
	if _, ok := out.Data["unchecked"]; ok {
		t.Fatal("unchecked non va emesso quando il catalogo c'e'")
	}
	// L'originale non va toccato.
	if ingresso[0].Severity != "high" || ingresso[0].Evidence["kev"] != nil {
		t.Fatal("finding in ingresso modificato in place")
	}
}

func TestKEVNonAbbassaEGravitaConfigurabile(t *testing.T) {
	prepara(t)
	out := esegui(t, map[string]any{"severity": "medium"}, plugincontract.FindingsData(ingresso))
	m := perKey(decodifica(t, out.Data["findings"]))
	if m["CVE-2024-6387"].Severity != "high" {
		t.Fatal("la gravita' non va mai abbassata")
	}
}

func TestKEVIrraggiungibile(t *testing.T) {
	s := prepara(t)
	s.status.Store(503)
	out := esegui(t, nil, plugincontract.FindingsData(ingresso))
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("con la fonte giu' findings non va emesso")
	}
	if fs := decodifica(t, out.Data["unchecked"]); len(fs) != len(ingresso) || fs[0].Severity != "high" {
		t.Fatalf("unchecked: %+v", fs)
	}
	if sm := out.Data["summary"].(map[string]any); sm["source_ok"] != false {
		t.Fatal("source_ok atteso false")
	}
}
