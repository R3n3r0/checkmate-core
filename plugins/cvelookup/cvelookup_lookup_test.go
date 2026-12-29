package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestCVELookupDaNmap(t *testing.T) {
	n := &nvdFinto{risposte: map[string]string{
		"cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*":      rispostaOpenSSH,
		"cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*": rispostaApache,
	}}
	prepara(t, n)
	out, err := esegui(t, map[string]any{}, map[string]any{"services": risultatoNmap})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(n.richieste) != 2 {
		t.Fatalf("attese 2 richieste (ssh e apache; il kernel senza versione si salta), fatte %d", len(n.richieste))
	}
	r := n.richieste[0]
	if !strings.Contains(r.URL.RawQuery, "noRejected") || r.URL.Query().Get("resultsPerPage") != "200" || r.Header.Get("apiKey") != "" {
		t.Fatalf("richiesta inattesa: %s %v", r.URL.RawQuery, r.Header)
	}

	fs := out.Data[plugincontract.FindingsPort].([]any)
	if len(fs) != 3 {
		t.Fatalf("attesi 3 finding, ottenuti %d: %v", len(fs), fs)
	}
	primo := fs[0].(map[string]any)
	if primo["key"] != "CVE-2024-6387" || primo["severity"] != "critical" || primo["kind"] != "cve" ||
		primo["asset"] != "10.0.0.5" || primo["port"] != 22 || primo["protocol"] != "tcp" {
		t.Fatalf("primo finding: %+v", primo)
	}
	if primo["title"] != "OpenSSH 8.2p1: CVE-2024-6387 (9.8)" {
		t.Errorf("titolo: %v", primo["title"])
	}
	if !strings.HasPrefix(primo["detail"].(string), "A security regression") {
		t.Errorf("dettaglio non in inglese: %v", primo["detail"])
	}
	ev := primo["evidence"].(map[string]any)
	if ev["cvss"] != 9.8 || !strings.Contains(ev["cvss_vector"].(string), "AC:L") {
		t.Errorf("doveva vincere la metrica Primary: %v", ev)
	}
	rif := primo["references"].([]any)
	if len(rif) != 2 || rif[0] != "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" {
		t.Errorf("riferimenti: %v", rif)
	}

	gravita := map[string]string{}
	for _, f := range fs {
		m := f.(map[string]any)
		gravita[m["key"].(string)] = m["severity"].(string)
	}
	if gravita["CVE-2008-3844"] != "high" {
		t.Errorf("fallback v2: %v", gravita)
	}
	if gravita["CVE-2021-41773"] != "medium" {
		t.Errorf("senza metriche attesa medium: %v", gravita)
	}

	sommario := out.Data["summary"].(map[string]any)
	saltati := sommario["skipped"].([]string)
	if len(saltati) != 1 || !strings.Contains(saltati[0], "8080") {
		t.Errorf("saltati: %v", saltati)
	}
	avvisi := sommario["warnings"].([]string)
	if len(avvisi) != 1 || !strings.Contains(avvisi[0], "1 CVE su 40") {
		t.Errorf("avvisi: %v", avvisi)
	}
	if righe := out.Data["cves"].([]map[string]any); len(righe) != 3 {
		t.Errorf("righe: %v", righe)
	}
}

func TestCVELookupListaCPEeChiave(t *testing.T) {
	n := &nvdFinto{risposte: map[string]string{"cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*": rispostaOpenSSH}}
	prepara(t, n)
	t.Setenv("TEST_NVD_KEY", "chiave-segreta")
	out, err := esegui(t, map[string]any{"host": "srv1", "api_key_env": "TEST_NVD_KEY", "match": "virtual", "results_per_cpe": 10},
		map[string]any{"services": []any{"cpe:/a:openbsd:openssh:8.2p1", "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(n.richieste) != 1 {
		t.Fatalf("i due CPE sono lo stesso: attesa 1 richiesta, fatte %d", len(n.richieste))
	}
	r := n.richieste[0]
	if r.Header.Get("apiKey") != "chiave-segreta" || r.URL.Query().Get("virtualMatchString") == "" || r.URL.Query().Get("resultsPerPage") != "10" {
		t.Fatalf("richiesta: %s %v", r.URL.RawQuery, r.Header)
	}
	fs := out.Data[plugincontract.FindingsPort].([]any)
	if len(fs) != 2 || fs[0].(map[string]any)["asset"] != "srv1" {
		t.Fatalf("finding: %v", fs)
	}
	if _, ok := fs[0].(map[string]any)["port"]; ok {
		t.Error("senza porta il finding non deve averne")
	}

	// Lista di CPE senza host: non c'e' un asset a cui attribuirli.
	if _, err := esegui(t, map[string]any{}, map[string]any{"services": []any{"cpe:/a:openbsd:openssh:8.2p1"}}); err == nil {
		t.Fatal("atteso errore per asset mancante")
	}
}
