package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValida(t *testing.T) {
	for _, raw := range []string{
		`{"min_decision":"none"}`, `{"mission_impact":"altissimo"}`, `{"asset_mission":"*.x=urgent"}`,
		`{"vulncheck_token_env":"vc-abc def"}`, `{"max_cves":9000}`, `{"cache_ttl_minutes":5000}`,
		`{"expected_inputs":4}`, `{"timeout_ms":999999}`, `{"sconosciuto":1}`,
	} {
		if _, err := leggiConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accettata", raw)
		}
	}
	if _, err := leggiConfig(json.RawMessage(`{"asset_mission":{"*.prod.*":"high"},"min_decision":"track*"}`)); err != nil {
		t.Errorf("config valida rifiutata: %v", err)
	}
}

func TestPuntiDaRecord(t *testing.T) {
	p, avviso := PuntiDaRecord([]byte(recordFinto("CVE-2024-1", "Public PoC", "Yes", "Total")))
	if p == nil || avviso != "" || p.Exploitation != esPoC || p.Automatable != "yes" || p.TechnicalImpact != impTotale {
		t.Fatalf("%+v %q", p, avviso)
	}
	if p, _ := PuntiDaRecord([]byte(`{"containers":{"adp":[{"providerMetadata":{"shortName":"altro"}}]}}`)); p != nil {
		t.Error("ADP di un altro fornitore letto")
	}
	if p, avviso := PuntiDaRecord([]byte(recordFinto("CVE-2024-1", "forse", "yes", "total"))); p != nil || avviso == "" {
		t.Error("valore fuori dall'albero accettato")
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, vulnpriority{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
