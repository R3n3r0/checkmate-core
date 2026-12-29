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

// TestLoadEnabledRiverificaChecksum è la regressione di S11: un binario
// alterato dopo l'installazione non va caricato al riavvio, e il plugin va
// disabilitato.
func TestLoadEnabledRiverificaChecksum(t *testing.T) {
	db := memDB(t)
	installDir := t.TempDir()
	svc := NewService(db, pluginhost.NewRegistry(), installDir).
		WithAllowUnsandboxed(true).
		WithLoader(contentLoader(nil))
	rec, err := svc.Install("demo", strings.NewReader("originale"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", "")
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	// Binario integro: si ricarica.
	var loaded []string
	reload := func() int {
		return NewService(db, pluginhost.NewRegistry(), installDir).WithLoader(contentLoader(&loaded)).LoadEnabled()
	}
	if n := reload(); n != 1 {
		t.Fatalf("binario integro: attesi 1 plugin caricati, ottenuti %d", n)
	}

	// Binario sostituito: non va eseguito e il plugin va disabilitato.
	if err := os.WriteFile(rec.Path, []byte("manomesso"), 0o755); err != nil {
		t.Fatal(err)
	}
	loaded = nil
	if n := reload(); n != 0 {
		t.Fatalf("binario manomesso caricato (%d)", n)
	}
	if len(loaded) != 0 {
		t.Fatalf("il binario manomesso è stato eseguito: %v", loaded)
	}
	var after model.InstalledPlugin
	db.Where("entry_id = ?", rec.EntryID).First(&after)
	if after.Enabled {
		t.Fatal("il plugin manomesso doveva essere disabilitato")
	}
	// Ripristinare il file non basta a farlo ripartire: va reinstallato.
	if err := os.WriteFile(rec.Path, []byte("originale"), 0o755); err != nil {
		t.Fatal(err)
	}
	if n := reload(); n != 0 {
		t.Fatalf("plugin disabilitato ricaricato (%d)", n)
	}
}

// TestLoadEnabledChecksumAssente verifica che un record legacy senza checksum
// venga ancora caricato (con un avviso nei log).
func TestLoadEnabledChecksumAssente(t *testing.T) {
	db := memDB(t)
	path := filepath.Join(t.TempDir(), "legacy")
	if err := os.WriteFile(path, []byte("legacy"), 0o755); err != nil {
		t.Fatal(err)
	}
	db.Create(&model.InstalledPlugin{
		EntryID: "demo@subprocess", Name: "demo", Runtime: string(pluginhost.RuntimeSubprocess),
		Trust: model.TrustUntrusted, Path: path, APIVersion: 1, Enabled: true,
	})
	svc := NewService(db, pluginhost.NewRegistry(), t.TempDir()).WithLoader(contentLoader(nil))
	if n := svc.LoadEnabled(); n != 1 {
		t.Fatalf("record legacy: atteso 1 plugin caricato, ottenuti %d", n)
	}
}

// TestLoadEnabledRiverificaFirma verifica che un plugin firmato venga
// ricaricato solo se la firma è ancora valida per una chiave fidata: togliere
// la chiave da PLUGIN_KEYS_DIR vale come revoca.
func TestLoadEnabledRiverificaFirma(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	keys := t.TempDir()
	writePubKey(t, keys, pub)
	v, err := LoadTrustedKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("binario fidato")
	firma := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))

	db := memDB(t)
	installDir := t.TempDir()
	svc := NewService(db, pluginhost.NewRegistry(), installDir).WithVerifier(v).WithLoader(contentLoader(nil))
	rec, err := svc.Install("demo.so", strings.NewReader(string(data)), pluginhost.RuntimeSo, model.TrustTrusted, firma, "")
	if err != nil {
		t.Fatalf("install firmato: %v", err)
	}
	if !rec.Signed || filepath.Ext(rec.Path) != ".so" {
		t.Fatalf("record inatteso: signed=%v path=%s", rec.Signed, rec.Path)
	}

	if n := NewService(db, pluginhost.NewRegistry(), installDir).WithVerifier(v).WithLoader(contentLoader(nil)).LoadEnabled(); n != 1 {
		t.Fatalf("firma valida: atteso 1 plugin caricato, ottenuti %d", n)
	}

	revocato, _ := LoadTrustedKeys(t.TempDir())
	if n := NewService(db, pluginhost.NewRegistry(), installDir).WithVerifier(revocato).WithLoader(contentLoader(nil)).LoadEnabled(); n != 0 {
		t.Fatalf("chiave revocata: il plugin firmato è stato caricato (%d)", n)
	}
	var after model.InstalledPlugin
	db.Where("entry_id = ?", rec.EntryID).First(&after)
	if after.Enabled {
		t.Fatal("il plugin con firma non più valida doveva essere disabilitato")
	}
}
