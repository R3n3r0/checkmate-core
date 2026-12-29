package plugins

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// TestUploadNonSovrascrivePluginInstallato è la regressione di S10: un upload
// con lo stesso nome di file di un plugin installato lo sovrascriveva e, se
// falliva, lo cancellava. Il nome del client non deve contare nulla.
func TestUploadNonSovrascrivePluginInstallato(t *testing.T) {
	db := memDB(t)
	installDir := t.TempDir()
	svc := NewService(db, pluginhost.NewRegistry(), installDir).
		WithAllowUnsandboxed(true).
		WithLoader(contentLoader(nil))

	rec, err := svc.Install("demo", strings.NewReader("originale"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", "")
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if filepath.Dir(rec.Path) != installDir || filepath.Base(rec.Path) != sha("originale") {
		t.Fatalf("percorso non derivato dal contenuto: %s", rec.Path)
	}
	if rec.Checksum != sha("originale") {
		t.Fatalf("checksum inatteso: %s", rec.Checksum)
	}

	// Stesso nome, contenuto che non carica: il plugin installato non va
	// toccato né prima (sovrascrittura) né dopo (pulizia dell'errore).
	for _, nome := range []string{"demo", rec.Path, "../" + filepath.Base(rec.Path), sha("originale")} {
		if _, err := svc.Install(nome, strings.NewReader("rotto"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", ""); err == nil {
			t.Fatalf("nome %q: un binario che non carica è stato accettato", nome)
		}
		got, err := os.ReadFile(rec.Path)
		if err != nil || string(got) != "originale" {
			t.Fatalf("nome %q: plugin installato alterato o rimosso: %q, %v", nome, got, err)
		}
	}
	if _, err := os.Stat(filepath.Join(installDir, sha("rotto"))); !os.IsNotExist(err) {
		t.Fatal("il binario dell'upload fallito è rimasto nella install dir")
	}
	noTempFiles(t, installDir)

	// Un nome con percorso non deve far uscire dalla install dir.
	if _, err := os.Stat(filepath.Join(filepath.Dir(installDir), filepath.Base(rec.Path))); !os.IsNotExist(err) {
		t.Fatal("upload scritto fuori dalla install dir")
	}
}

// TestUploadFirmaNonValidaNonLasciaFile verifica che un upload rifiutato in
// verifica non scriva nulla oltre al temporaneo, e che questo venga rimosso.
func TestUploadFirmaNonValidaNonLasciaFile(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	keys := t.TempDir()
	writePubKey(t, keys, pub)
	v, err := LoadTrustedKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	_, altra, _ := ed25519.GenerateKey(nil)
	firmaAltrui := base64.StdEncoding.EncodeToString(ed25519.Sign(altra, []byte("binario")))

	installDir := t.TempDir()
	loaded := false
	svc := NewService(memDB(t), pluginhost.NewRegistry(), installDir).
		WithVerifier(v).
		WithLoader(func(string, pluginhost.Runtime, string) (pluginhost.Runner, error) {
			loaded = true
			return &fakeRunner{name: "demo", rt: pluginhost.RuntimeSo}, nil
		})

	if _, err := svc.Install("demo.so", strings.NewReader("binario"), pluginhost.RuntimeSo, model.TrustTrusted, firmaAltrui, ""); err == nil {
		t.Fatal("firma di una chiave non fidata accettata")
	}
	if loaded {
		t.Fatal("il binario con firma non valida è stato caricato")
	}
	entries, _ := os.ReadDir(installDir)
	if len(entries) != 0 {
		t.Fatalf("la install dir doveva restare vuota, trovati %d file", len(entries))
	}
}

// TestReinstallRimuoveBinarioPrecedente verifica che reinstallare un plugin
// disabilitato con un binario nuovo non lasci il vecchio nella install dir.
func TestReinstallRimuoveBinarioPrecedente(t *testing.T) {
	db := memDB(t)
	installDir := t.TempDir()
	svc := NewService(db, pluginhost.NewRegistry(), installDir).
		WithAllowUnsandboxed(true).
		WithLoader(contentLoader(nil))
	first, err := svc.Install("demo", strings.NewReader("v1"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Nuovo processo (registry vuoto), nuovo binario per lo stesso plugin.
	svc2 := NewService(db, pluginhost.NewRegistry(), installDir).
		WithAllowUnsandboxed(true).
		WithLoader(contentLoader(nil))
	second, err := svc2.Install("demo", strings.NewReader("v2"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if second.Path == first.Path {
		t.Fatal("contenuti diversi devono avere percorsi diversi")
	}
	if _, err := os.Stat(first.Path); !os.IsNotExist(err) {
		t.Fatal("il binario precedente non è stato rimosso")
	}

	if err := svc2.Uninstall(second.EntryID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(second.Path); !os.IsNotExist(err) {
		t.Fatal("uninstall non ha rimosso il binario")
	}
}
