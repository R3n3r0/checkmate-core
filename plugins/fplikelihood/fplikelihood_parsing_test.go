package main

import (
	"strings"
	"testing"
)

func TestBundleDebian(t *testing.T) {
	d, err := LeggiBundleDebian(strings.NewReader(bundleDebian), []string{"CVE-2024-6387", "CVE-2000-0001"})
	if err != nil {
		t.Fatal(err)
	}
	st := d["CVE-2024-6387"].Pacchetti["openssh"]
	if st["12"].Stato != statoCorretto || st["11"].Stato != statoNonAffetto {
		t.Fatalf("openssh: %+v", st)
	}
	if _, ok := st["sid"]; ok {
		t.Fatal("sid non è una release di produzione")
	}
	if d["CVE-2000-0001"].Trovata {
		t.Fatal("CVE assente trovata")
	}
	if _, err := LeggiBundleDebian(strings.NewReader(`[1,2]`), nil); err == nil {
		t.Fatal("bundle non oggetto accettato")
	}
	if _, err := LeggiBundleDebian(&contatore{r: strings.NewReader(bundleDebian), max: 100}, []string{"CVE-2024-6387"}); err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Fatalf("tetto: %v", err)
	}
}

func TestIndizioBanner(t *testing.T) {
	casi := []struct{ testo, distro, versione string }{
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "debian:12", "9.2p1-2+deb12u3"},
		{"9.2p1 Debian 2+deb12u3 protocol 2.0", "debian:12", "9.2p1-2+deb12u3"},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "ubuntu", "8.9p1-3ubuntu0.10"},
		{"1.2.3 Ubuntu 0ubuntu0.22.04.1", "ubuntu:22.04", "1.2.3-0ubuntu0.22.04.1"},
		{"SSH-2.0-OpenSSH_7.9p1 Debian-10", "debian", "7.9p1-10"},
	}
	for _, c := range casi {
		d, v, ok := IndizioBanner(c.testo)
		if !ok || d.String() != c.distro || v != c.versione {
			t.Errorf("%q: %v %q %v", c.testo, d, v, ok)
		}
	}
	if _, _, ok := IndizioBanner("Apache/2.4.57 (Debian)"); ok {
		t.Error("banner senza revisione accettato")
	}
}

func TestConfrontoDpkg(t *testing.T) {
	casi := []struct {
		a, b   string
		atteso int
	}{
		{"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", 0},
		{"1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3", -1},
		{"1:9.2p1-2+deb12u10", "1:9.2p1-2+deb12u3", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0-1", "1.0", 1},
		{"2:1.0", "1:9.9", 1},
		{"1.0a", "1.0+", -1},
		{"6.1.76-1", "6.1.76-1~deb12u1", 1},
		{"1:8.9p1-3ubuntu0.10", "1:8.9p1-3ubuntu0.6", 1},
	}
	for _, c := range casi {
		if got := ConfrontaDpkg(c.a, c.b, false); got != c.atteso {
			t.Errorf("dpkg %s vs %s: %d, atteso %d", c.a, c.b, got, c.atteso)
		}
	}
	// Epoca ereditata dal banner.
	if ConfrontaDpkg("9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", true) != 0 || ConfrontaDpkg("9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", false) != -1 {
		t.Error("eredità dell'epoca")
	}
}

func TestConfrontoRPM(t *testing.T) {
	casi := []struct {
		a, b   string
		atteso int
	}{
		{"0:8.7p1-38.el9_4.1", "8.7p1-38.el9_4.1", 0},
		{"8.7p1-38.el9", "0:8.7p1-38.el9_4.1", -1},
		{"8.7p1-43.el9", "0:8.7p1-38.el9_4.1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0^git1-1", "1.0.1-1", -1},
		{"1.010-1", "1.9-1", 1},
		{"1.0a-1", "1.0-1", 1},
		{"1:1.0-1", "2.0-1", 1},
	}
	for _, c := range casi {
		if got := ConfrontaRPM(c.a, c.b, false); got != c.atteso {
			t.Errorf("rpm %s vs %s: %d, atteso %d", c.a, c.b, got, c.atteso)
		}
	}
	if f := flussoRPM("0:8.7p1-38.el9_4.1"); f != "el9_4" {
		t.Errorf("flusso: %q", f)
	}
	if f := sceltaFix(famRedHat, "8.7p1-31.el9_2", []string{"0:8.7p1-38.el9_4.1", "0:8.7p1-30.el9_2.4"}); f != "0:8.7p1-30.el9_2.4" {
		t.Errorf("fix dello stesso flusso: %q", f)
	}
}
