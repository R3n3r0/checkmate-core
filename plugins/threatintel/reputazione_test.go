package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestThreatIntelAbuseIPDB(t *testing.T) {
	ab, _ := preparaReputazione(t)
	out, err := esegui(t, map[string]any{"sources": []string{"abuseipdb"}, "abuseipdb_key_env": "TI_TEST_ABUSEIPDB", "abuseipdb_max_age_days": 30},
		map[string]any{"assets": []any{"198.51.100.9", "203.0.113.5", "203.0.113.8", "203.0.113.77", "evil.example", "10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	m := decodifica(t, out.Data["findings"])
	f := m["198.51.100.9|abuseipdb/ip"]
	if f.Kind != "threat-intel" || f.Severity != "high" || f.Evidence["abuse_confidence_score"] != float64(92) || f.Evidence["total_reports"] != float64(41) {
		t.Fatalf("abuseipdb: %+v", f)
	}
	if f := m["203.0.113.5|abuseipdb/ip"]; f.Severity != "medium" {
		t.Fatalf("punteggio 30 sopra la soglia di default: %+v", f)
	}
	if len(m) != 2 {
		t.Fatalf("attesi 2 finding (whitelist e pulito esclusi): %v", m)
	}
	if len(ab.percorsi) != 4 {
		t.Fatalf("attese 4 richieste (solo IP pubblici): %v", ab.percorsi)
	}
	for _, p := range ab.percorsi {
		if strings.Contains(p, "evil.example") || strings.Contains(p, "10.0.0.1") {
			t.Fatalf("a AbuseIPDB solo IP pubblici: %s", p)
		}
		if !strings.Contains(p, "maxAgeInDays=30") {
			t.Fatalf("finestra non passata: %s", p)
		}
	}
	// Il dominio e' fuori perimetro, non un controllo mancato.
	b, _ := json.Marshal(out.Data["result"])
	if !strings.Contains(string(b), `"not-applicable"`) {
		t.Fatalf("righe: %s", b)
	}

	// Soglia piu' alta: il 30 non passa.
	out, err = esegui(t, map[string]any{"sources": []string{"abuseipdb"}, "abuseipdb_key_env": "TI_TEST_ABUSEIPDB", "abuseipdb_min_score": 50},
		map[string]any{"assets": []any{"203.0.113.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := out.Data["findings"].([]any); !ok || len(fs) != 0 {
		t.Fatalf("sotto abuseipdb_min_score: lista vuota attesa, %#v", out.Data["findings"])
	}
}

func TestThreatIntelAbuseIPDBGiu(t *testing.T) {
	ab, _ := preparaReputazione(t)
	ab.status = 429
	out, err := esegui(t, map[string]any{"sources": []string{"abuseipdb"}, "abuseipdb_key_env": "TI_TEST_ABUSEIPDB"},
		map[string]any{"assets": []any{"198.51.100.9"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("quota esaurita: niente findings")
	}
	b, _ := json.Marshal(out.Data["summary"])
	if strings.Contains(string(b), "chiave-abuseipdb") || !strings.Contains(string(b), "429") {
		t.Fatalf("sommario: %s", b)
	}
}

func TestThreatIntelVirusTotal(t *testing.T) {
	_, vt := preparaReputazione(t)
	cfg := map[string]any{"sources": []string{"virustotal"}, "virustotal_key_env": "TI_TEST_VT", "virustotal_premium": true}
	out, err := esegui(t, cfg, map[string]any{"assets": []any{"evil.example", "198.51.100.9", "clean.example"}})
	if err != nil {
		t.Fatal(err)
	}
	m := decodifica(t, out.Data["findings"])
	f := m["evil.example|virustotal/domain"]
	if f.Severity != "high" || f.Evidence["malicious"] != float64(7) || len(f.References) != 1 || f.References[0] != "https://www.virustotal.com/gui/domain/evil.example" {
		t.Fatalf("virustotal: %+v", f)
	}
	if motori, _ := f.Evidence["sample_engines"].([]any); len(motori) != 2 {
		t.Fatalf("motori: %v", f.Evidence["sample_engines"])
	}
	if len(m) != 1 {
		t.Fatalf("un solo motore sotto la soglia di 2: %v", m)
	}
	if len(vt.percorsi) != 3 {
		t.Fatalf("richieste: %v", vt.percorsi)
	}
}

func TestThreatIntelVirusTotalPremium(t *testing.T) {
	_, vt := preparaReputazione(t)
	_, err := esegui(t, map[string]any{"sources": []string{"virustotal"}, "virustotal_key_env": "TI_TEST_VT"}, map[string]any{"assets": "evil.example"})
	if err == nil || !strings.Contains(err.Error(), "Premium") {
		t.Fatalf("senza virustotal_premium: %v", err)
	}
	// Anche dal default delle fonti: la chiave indicata non basta.
	if _, err := esegui(t, map[string]any{"auth_key_env": "TI_TEST_ABUSE", "virustotal_key_env": "TI_TEST_VT"}, map[string]any{"assets": "evil.example"}); err == nil {
		t.Fatal("virustotal dal default senza virustotal_premium")
	}
	if len(vt.percorsi) != 0 {
		t.Fatal("nessuna richiesta a VirusTotal senza la dichiarazione Premium")
	}
	for _, cfg := range []map[string]any{
		{"auth_key_env": "TI_TEST_ABUSE", "virustotal_premium": true},
		{"auth_key_env": "TI_TEST_ABUSE", "abuseipdb_min_score": 10},
		{"sources": []string{"abuseipdb"}, "abuseipdb_key_env": "TI_TEST_ABUSEIPDB", "abuseipdb_min_score": 101},
		{"sources": []string{"abuseipdb"}, "abuseipdb_key_env": "TI_TEST_ABUSEIPDB", "abuseipdb_max_age_days": 366},
		{"sources": []string{"abuseipdb"}},
		{"sources": []string{"virustotal"}, "virustotal_key_env": "TI_TEST_VT", "virustotal_premium": true, "virustotal_min_detections": 21},
	} {
		if _, err := esegui(t, cfg, map[string]any{"assets": "198.51.100.9"}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
}
