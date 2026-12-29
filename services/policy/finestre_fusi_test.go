package policy

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	// I test non dipendono dai fusi installati sulla macchina.
	_ "time/tzdata"
)

// TestFusiNonAmmessi: i nomi che macOS carica dal filesystem ma Linux no, e
// quelli che non dicono il luogo, si rifiutano su ogni macchina; il
// messaggio suggerisce il nome IANA.
func TestFusiNonAmmessi(t *testing.T) {
	for _, fuso := range []string{
		"europe/rome", "utc", "UTc", "Europe/rome", "./Europe/Rome", "Europe//Rome", "Europe/Rome/",
		"Etc/GMT+1", "Etc/GMT-2", "EST", "CET", "GMT", "GMT0", "MST7MDT", "Factory", "posixrules", "Etc/../UTC",
		// Maiuscole sbagliate a metà del nome: hanno la forma di un nome
		// IANA, e su macOS LoadLocation li carica (nomeFusoEsatto).
		"Europe/ROME", "Europe/RoMe", "EUROPE/Rome", "America/New_york", "America/Argentina/Buenos_aires", "Etc/UtC",
	} {
		_, err := ParseFinestra("lun 08:00-19:00 " + fuso)
		if err == nil {
			t.Fatalf("fuso %q accettato", fuso)
		}
		if !strings.Contains(err.Error(), "fuso") || !strings.Contains(err.Error(), "Europe/Rome") {
			t.Fatalf("fuso %q: %v, atteso che suggerisca il nome IANA", fuso, err)
		}
	}
	// UTC, Etc/UTC e i nomi di un luogo restano, e si rileggono uguali.
	for _, fuso := range []string{"UTC", "Etc/UTC", "Europe/Rome", "America/Argentina/Buenos_Aires", "America/Port-au-Prince", "Asia/Ho_Chi_Minh"} {
		f, err := ParseFinestra("lun 08:00-19:00 " + fuso)
		if err != nil {
			t.Fatalf("fuso %q: %v", fuso, err)
		}
		if f.fuso != fuso {
			t.Fatalf("fuso %q letto come %q", fuso, f.fuso)
		}
	}
}

// TestNomeFusoEsatto: la ricerca del nome distingue le maiuscole su ogni
// filesystem, in una cartella e in uno zip come zoneinfo.zip. Un nome che
// nessuna fonte ha, in nessuna forma, è venuto dai dati incorporati e va.
func TestNomeFusoEsatto(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Europe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Europe", "Rome"), []byte("TZif"), 0o644); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "zoneinfo.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for _, n := range []string{"America/New_York", "Asia/Tokyo"} {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte("TZif"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = zf.Close()

	vecchie := fontiFusi
	t.Cleanup(func() {
		fontiFusi = vecchie
		fusiEsatti.Clear()
	})
	fontiFusi = func() []string { return []string{filepath.Join(dir, "assente"), dir, zipPath} }
	fusiEsatti.Clear()
	casi := map[string]bool{
		"Europe/Rome": true, "Europe/ROME": false, "EUROPE/Rome": false, "europe/rome": false,
		"America/New_York": true, "America/New_york": false,
		"Asia/Tokyo": true, "Asia/TOKYO": false,
		// Non c'è in nessuna forma: dai dati incorporati.
		"Africa/Cairo": true,
		// Sotto una cartella che c'è ma con un nome che non c'è.
		"Europe/Paris": true,
	}
	for nome, atteso := range casi {
		if got := nomeFusoEsatto(nome); got != atteso {
			t.Errorf("%q: %v, atteso %v", nome, got, atteso)
		}
	}
	// Il nome esatto in una fonte basta, anche se un'altra lo ha solo con
	// altre maiuscole.
	altra := t.TempDir()
	if err := os.MkdirAll(filepath.Join(altra, "EUROPE"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(altra, "EUROPE", "ROME"), []byte("TZif"), 0o644); err != nil {
		t.Fatal(err)
	}
	fontiFusi = func() []string { return []string{altra, dir} }
	fusiEsatti.Clear()
	if !nomeFusoEsatto("Europe/Rome") || nomeFusoEsatto("Europe/rome") {
		t.Error("nome esatto nella seconda fonte, piegato nella prima")
	}
}
