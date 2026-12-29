package main

import (
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestPunteggioCVSS3(t *testing.T) {
	casi := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":     9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":     10.0,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H":     8.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N":     6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N":     5.5,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N":     5.0,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N":     1.6,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":     0,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H/E:P": 9.1,
	}
	for v, atteso := range casi {
		got, err := PunteggioCVSS3(v)
		if err != nil || got != atteso {
			t.Errorf("%s: %v %v, atteso %v", v, got, err, atteso)
		}
	}
	for _, v := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:L/Au:N/C:P/I:P/A:P"} {
		if _, err := PunteggioCVSS3(v); err == nil {
			t.Errorf("%q: doveva essere rifiutato", v)
		}
	}
}

func TestManifest(t *testing.T) {
	m := osvlookup{}.Manifest()
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	ok := false
	for _, o := range m.Outputs {
		ok = ok || (o.Name == plugincontract.FindingsPort && o.Type == plugincontract.TypeFindings)
	}
	if !ok || m.Name != "osv-lookup" {
		t.Fatalf("manifest: %+v", m)
	}
}

// Gli esempi passano da leggiConfig, la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, osvlookup{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}

// L'uscita packages di sbom-import: un oggetto con asset e righe con
// ecosistema, senza manager. Ogni riga tiene il proprio ecosistema e l'asset
// viene dall'oggetto.
func TestIngressoSBOMImport(t *testing.T) {
	in := map[string]any{"packages": map[string]any{
		"asset": "shop-api", "source": "sbom", "format": "cyclonedx",
		"packages": []map[string]any{
			{"name": "openssl", "version": "3.0.11-1~deb12u2", "ecosystem": "Debian:12", "purl": "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12", "binary": "libssl3"},
			{"name": "@babel/core", "version": "7.20.0", "ecosystem": "npm", "purl": "pkg:npm/%40babel/core@7.20.0"},
			{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
		},
	}}
	pp, saltati, err := Raccogli(config{}, in)
	if err != nil || len(saltati) != 0 || len(pp) != 3 {
		t.Fatalf("%v %v %v", pp, saltati, err)
	}
	for _, p := range pp {
		if p.Asset != "shop-api" || p.Ecosistema == "" {
			t.Errorf("riga: %+v", p)
		}
	}
	if pp[1].Nome != "@babel/core" || pp[1].Ecosistema != "npm" {
		t.Errorf("npm: %+v", pp[1])
	}
}
