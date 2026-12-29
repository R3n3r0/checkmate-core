package main

import (
	"strings"
	"testing"
)

// --- parser ---

func TestParseOSReleaseEcosistema(t *testing.T) {
	casi := []struct{ testo, eco, fam string }{
		{osDebian10, "Debian:10", "debian"},
		{osUbuntu, "Ubuntu:22.04:LTS", "debian"},
		{osRocky, "Rocky Linux:9", "rhel"},
		{"ID=alpine\nVERSION_ID=3.20.3\n", "Alpine:v3.20", "alpine"},
		{"ID=\"sles\"\nVERSION_ID=\"15.6\"\n", "SUSE:Linux Enterprise Server 15 SP6", "suse"},
		{"ID=rhel\nVERSION_ID=9.4\n", "", "rhel"},
	}
	for _, c := range casi {
		s := ParseOSRelease([]byte(c.testo))
		if got := EcosistemaOSV(s); got != c.eco {
			t.Errorf("%s: ecosistema %q, atteso %q", s.ID, got, c.eco)
		}
		if s.famiglia() != c.fam {
			t.Errorf("%s: famiglia %q", s.ID, s.famiglia())
		}
	}
	if s := ParseOSRelease([]byte("ID=\"x; rm -rf /\"\n")); s.ID != "" {
		t.Fatalf("ID non valido accettato: %q", s.ID)
	}
}

func TestParseDpkg(t *testing.T) {
	p := ParseDpkg([]byte(dpkgUscita))
	if len(p) != 2 {
		t.Fatalf("pacchetti %+v", p)
	}
	if p[0].Sorgente != "openssl" || p[1].Sorgente != "openssl" || p[1].Nome != "libssl1.1" {
		t.Fatalf("sorgenti %+v", p)
	}
}

func TestParseRpm(t *testing.T) {
	u := "openssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
		"bash\t(none)\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n" +
		"gpg-pubkey\t(none)\tabc\tdef\t(none)\t(none)\n"
	p := ParseRpm([]byte(u))
	if len(p) != 2 {
		t.Fatalf("%+v", p)
	}
	if p[0].Versione != "1:3.0.7-27.el9" || p[0].Sorgente != "openssl" || p[0].VersioneSorgente != "1:3.0.7-27.el9" {
		t.Fatalf("openssl-libs %+v", p[0])
	}
	if p[1].Versione != "5.1.8-9.el9" {
		t.Fatalf("bash %+v", p[1])
	}
}

func TestParseApk(t *testing.T) {
	u := "C:Q1abc=\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\n\nP:musl\nV:1.2.5-r0\nA:x86_64\n"
	p := ParseApk([]byte(u))
	if len(p) != 2 || p[0].Sorgente != "openssl" || p[1].Sorgente != "musl" {
		t.Fatalf("%+v", p)
	}
}

func TestParseSSeProcNet(t *testing.T) {
	s := ParseSS([]byte(ssUscita))
	inv := &Inventario{Ascolto: s}
	if got := joinInt(inv.porteAscolto()); got != "22,443" {
		t.Fatalf("porte esterne %q (%+v)", got, s)
	}
	// 0100007F:1538 = 127.0.0.1:5432, 00000000:0016 = 0.0.0.0:22 (LISTEN).
	tcp := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n" +
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n" +
		"   2: 0500000A:A2C4 0600000A:0016 01 00000000:00000000 00:00000000 00000000\n"
	p := ParseProcNet([]byte(tcp), "tcp")
	if len(p) != 2 || p[0].Porta != 22 || p[0].Indirizzo != "0.0.0.0" || !p[1].Locale || p[1].Porta != 5432 {
		t.Fatalf("%+v", p)
	}
}

func TestParseAggiornamenti(t *testing.T) {
	a := ParseApt([]byte(aptUscita))
	if a.Totale != 2 || a.Sicurezza != 1 || a.Esempi[0] != "openssl" {
		t.Fatalf("apt %+v", a)
	}
	c := ParseCheckUpdate([]byte("\nopenssl-libs.x86_64   1:3.0.7-28.el9_4   baseos\nLast metadata expiration check: 0:10:00 ago\n"), "dnf")
	if c.Sicurezza != 1 {
		t.Fatalf("dnf %+v", c)
	}
	z := ParseZypper([]byte("5 patches needed (2 security patches)"), 101)
	if z.Totale != 5 || z.Sicurezza != 2 {
		t.Fatalf("zypper %+v", z)
	}
}

func TestParseSSHD(t *testing.T) {
	m := ParseSSHD([]byte(sshdUscita))
	if m["permitrootlogin"] != "yes" || !strings.Contains(m["hostkey"], ",") {
		t.Fatalf("%+v", m)
	}
}
