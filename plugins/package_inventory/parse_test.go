package main

import (
	"fmt"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestParseDpkg(t *testing.T) {
	out := "libc6\t2.36-9+deb12u7\n" +
		"openssl\t3.0.15-1~deb12u1\n" +
		"\n" +
		"riga-malformata-senza-tab\n" +
		"  ca-certificates\t20230311  \n"

	pkgs := parseDpkg(out)
	if len(pkgs) != 3 {
		t.Fatalf("attesi 3 pacchetti, ottenuti %d: %#v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "libc6" || pkgs[0].Version != "2.36-9+deb12u7" {
		t.Errorf("primo pacchetto inatteso: %#v", pkgs[0])
	}
	// La versione deve arrivare intatta: è il dato su cui si fa il confronto CVE.
	if pkgs[1].Version != "3.0.15-1~deb12u1" {
		t.Errorf("versione troncata: %#v", pkgs[1])
	}
	if pkgs[2].Name != "ca-certificates" || pkgs[2].Version != "20230311" {
		t.Errorf("spazi non ripuliti: %#v", pkgs[2])
	}
}

func TestParseApk(t *testing.T) {
	out := "busybox-1.36.1-r29\n" +
		"ca-certificates-bundle-20240705-r0\n" +
		"musl-1.2.5-r0\n" +
		"\n" +
		"senzaversione\n"

	pkgs := parseApk(out)
	if len(pkgs) != 4 {
		t.Fatalf("attesi 4 pacchetti, ottenuti %d: %#v", len(pkgs), pkgs)
	}

	casi := []struct{ name, version string }{
		{"busybox", "1.36.1-r29"},
		// Il nome contiene trattini: la versione va riconosciuta dalla coda.
		{"ca-certificates-bundle", "20240705-r0"},
		{"musl", "1.2.5-r0"},
		// Riga senza coda versione: si conserva il nome, versione vuota.
		{"senzaversione", ""},
	}
	for i, atteso := range casi {
		if pkgs[i].Name != atteso.name || pkgs[i].Version != atteso.version {
			t.Errorf("pacchetto %d: atteso %s/%s, ottenuto %s/%s",
				i, atteso.name, atteso.version, pkgs[i].Name, pkgs[i].Version)
		}
	}
}

// Execute non ha una validazione separata: un gestore sconosciuto fallisce in
// list. Qui si controllano gli stessi valori che list accetta.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, packageInventory{}.Manifest(), func(c config) error {
		switch c.Manager {
		case "", "auto", "dpkg", "apk":
			return nil
		}
		return fmt.Errorf("gestore di pacchetti non supportato: %q", c.Manager)
	})
}
