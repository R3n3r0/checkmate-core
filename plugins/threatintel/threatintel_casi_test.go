package main

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestThreatIntelFonti(t *testing.T) {
	a := prepara(t)
	monte := []plugincontract.Finding{{Asset: "198.51.100.9", Kind: "open-port", Key: "tcp/443", Title: "443"}}
	out, err := esegui(t, map[string]any{"auth_key_env": "TI_TEST_ABUSE", "otx_key_env": "TI_TEST_OTX"},
		map[string]any{"assets": []any{"evil.example", "clean.example", "203.0.113.5", "10.1.1.1"}, "findings": plugincontract.FindingsData(monte)})
	if err != nil {
		t.Fatal(err)
	}
	m := decodifica(t, out.Data["findings"])
	if _, ok := m["198.51.100.9|tcp/443"]; !ok {
		t.Fatal("passaggio del finding in ingresso")
	}
	if f := m["evil.example|urlhaus/domain"]; f.Kind != "threat-intel" || f.Severity != "high" || f.Evidence["online"] != float64(1) {
		t.Fatalf("urlhaus: %+v", f)
	}
	if f := m["198.51.100.9|urlhaus/ip"]; f.Severity != "medium" {
		t.Fatalf("urlhaus offline: %+v", f)
	}
	if f := m["198.51.100.9|threatfox/ip"]; f.Severity != "high" || f.Evidence["iocs"] != float64(1) {
		t.Fatalf("threatfox: %+v", f)
	}
	if _, ok := m["203.0.113.5|threatfox/ip"]; ok {
		t.Fatal("un IOC di un altro IP non vale")
	}
	if f := m["198.51.100.9|otx/ip"]; f.Severity != "medium" || f.Evidence["pulses"] != float64(3) {
		t.Fatalf("otx: %+v", f)
	}
	if len(m) != 5 {
		t.Fatalf("attesi 5 finding, %d: %v", len(m), m)
	}
	for _, c := range append(a.uh.chiamate, a.tf.chiamate...) {
		if strings.Contains(c, "10.1.1.1") {
			t.Fatal("un IP privato non va mandato alle fonti")
		}
	}
}

func TestThreatIntelChiavi(t *testing.T) {
	prepara(t)
	if _, err := esegui(t, nil, map[string]any{"assets": "evil.example"}); err == nil || !strings.Contains(err.Error(), "Auth-Key") {
		t.Fatalf("senza auth_key_env: %v", err)
	}
	if _, err := esegui(t, map[string]any{"auth_key_env": chiave}, map[string]any{"assets": "evil.example"}); err == nil || strings.Contains(err.Error(), chiave) {
		t.Fatalf("un valore al posto del nome: %v", err)
	}
	if _, err := esegui(t, map[string]any{"sources": []string{"otx"}}, map[string]any{"assets": "evil.example"}); err == nil {
		t.Fatal("otx senza chiave")
	}
	// Solo OTX: non serve la chiave di abuse.ch.
	if _, err := esegui(t, map[string]any{"sources": []string{"otx"}, "otx_key_env": "TI_TEST_OTX"}, map[string]any{"assets": "evil.example"}); err != nil {
		t.Fatal(err)
	}
	// Chiave sbagliata: errore della fonte, niente findings, nessun segreto nei messaggi.
	t.Setenv("TI_TEST_SBAGLIATA", "chiave-sbagliata")
	out, err := esegui(t, map[string]any{"auth_key_env": "TI_TEST_SBAGLIATA"}, map[string]any{"assets": "evil.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("chiave rifiutata: niente findings")
	}
	b, _ := json.Marshal(out.Data["summary"])
	if strings.Contains(string(b), "chiave-sbagliata") || !strings.Contains(string(b), "401") {
		t.Fatalf("sommario: %s", b)
	}
}

func TestThreatIntelFonteGiu(t *testing.T) {
	a := prepara(t)
	a.uh.status = 503
	monte := []plugincontract.Finding{{Asset: "198.51.100.9", Kind: "open-port", Key: "tcp/443", Title: "443"}}
	out, err := esegui(t, map[string]any{"auth_key_env": "TI_TEST_ABUSE"}, map[string]any{"findings": plugincontract.FindingsData(monte)})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("fonte giu': niente findings")
	}
	if len(decodifica(t, out.Data["unchecked"])) != 1 {
		t.Fatal("unchecked atteso")
	}
}

func TestThreatIntelPulito(t *testing.T) {
	prepara(t)
	out, err := esegui(t, map[string]any{"auth_key_env": "TI_TEST_ABUSE"}, map[string]any{"assets": "clean.example"})
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := out.Data["findings"].([]any); !ok || len(fs) != 0 {
		t.Fatalf("attesa lista vuota: %#v", out.Data["findings"])
	}
}

func TestThreatIntelErrori(t *testing.T) {
	prepara(t)
	for _, cfg := range []map[string]any{
		{"auth_key_env": "TI_TEST_ABUSE", "sources": []string{"shodan"}},
		{"auth_key_env": "TI_TEST_ABUSE", "sources": []string{}},
		{"auth_key_env": "TI_TEST_ABUSE", "max_assets": 201},
		{"auth_key_env": "TI_TEST_ABUSE", "timeout_ms": 120001},
		{"auth_key_env": "TI_TEST_ABUSE", "apikey": "x"},
	} {
		if _, err := esegui(t, cfg, map[string]any{"assets": "evil.example"}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute. Le chiavi citate dagli esempi devono esistere,
// altrimenti leggiConfig le rifiuta.
func TestEsempiManifest(t *testing.T) {
	t.Setenv("THREAT_INTEL_ABUSECH_KEY", "chiave-di-prova")
	t.Setenv("THREAT_INTEL_OTX_KEY", "chiave-di-prova")
	t.Setenv("THREAT_INTEL_ABUSEIPDB_KEY", "chiave-di-prova")
	manifestcheck.Esempi(t, threatintel{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
