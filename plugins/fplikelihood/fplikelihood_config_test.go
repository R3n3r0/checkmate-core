package main

import (
	"encoding/json"
	"fmt"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigRifiutata(t *testing.T) {
	for _, cfg := range []string{
		`{"sources":["suse"]}`,
		`{"kinds":["risk"]}`,
		`{"min_likelihood":0.2}`,
		`{"assets":[{"asset":"x","distro":"windows:11"}]}`,
		`{"assets":[{"asset":"x","distro":"ubuntu:22"}]}`,
		`{"products":{"php:php":"php; rm -rf"}}`,
		`{"max_cves":9000}`,
		`{"timeout_ms":5}`,
		`{"campo":1}`,
	} {
		if _, err := leggiConfig(json.RawMessage(cfg)); err == nil {
			t.Errorf("config accettata: %s", cfg)
		}
	}
}

func TestStatoNeiLimiti(t *testing.T) {
	azzeraCache()
	var chiavi []string
	for i := 0; i < 5000; i++ {
		cve := fmt.Sprintf("CVE-2024-%05d", i)
		inCache(fonteRedHat, cve, DatiCVE{Trovata: true, Letto: int64(i), Pacchetti: map[string]map[string]StatoPacchetto{
			"kernel": {"9": {Stato: statoCorretto, Fix: []string{"0:5.14.0-427.13.1.el9_4"}}, "8": {Stato: statoAperto}}}})
		chiavi = append(chiavi, chiaveCache(fonteRedHat, cve))
	}
	b := scriviStato(chiavi)
	if len(b) > maxStato {
		t.Fatalf("stato di %d byte", len(b))
	}
	if n := caricaStato(b); n != 0 {
		// Le voci sono gia' nella cache del processo, con lo stesso Letto.
		t.Fatalf("caricate %d voci già presenti", n)
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, fpLikelihood{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
