package plugins

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

func writePubKey(t *testing.T, dir string, pub ed25519.PublicKey) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "k.pub"),
		[]byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSignVerifyRoundtrip verifica firma valida, chiave sconosciuta e dato alterato.
func TestSignVerifyRoundtrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	writePubKey(t, dir, pub)

	v, err := LoadTrustedKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !v.HasKeys() {
		t.Fatal("nessuna chiave caricata")
	}

	data := []byte("bytes-del-plugin")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))

	id, err := v.Verify(data, sig)
	if err != nil || id != KeyID(pub) {
		t.Fatalf("firma valida non accettata: id=%s err=%v", id, err)
	}
	// Dato alterato -> firma non valida.
	if _, err := v.Verify([]byte("altro"), sig); err == nil {
		t.Fatal("firma su dato diverso doveva fallire")
	}
	// Chiave non fidata.
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	badSig := base64.StdEncoding.EncodeToString(ed25519.Sign(otherPriv, data))
	if _, err := v.Verify(data, badSig); err == nil {
		t.Fatal("firma di chiave non fidata doveva fallire")
	}
}

// TestInstallSignaturePolicy verifica la policy: un plugin fidato richiede una
// firma valida da una chiave fidata.
func TestInstallSignaturePolicy(t *testing.T) {
	db := memDB(t)
	reg := pluginhost.NewRegistry()

	// Binario finto su disco (il fake loader non lo esegue, ma la firma è sui suoi byte).
	bin := filepath.Join(t.TempDir(), "p.bin")
	binData := []byte("BINARIO-PLUGIN")
	if err := os.WriteFile(bin, binData, 0o755); err != nil {
		t.Fatal(err)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	keys := t.TempDir()
	writePubKey(t, keys, pub)
	v, _ := LoadTrustedKeys(keys)

	svc := NewService(db, reg, t.TempDir()).
		WithLoader(fakeLoader(pluginhost.RuntimeSubprocess)).
		WithVerifier(v)

	opts := installOpts{runtime: pluginhost.RuntimeSubprocess, trust: model.TrustTrusted, requireSignature: true}

	// Nessuna firma -> rifiutato.
	if _, err := svc.install(bin, opts); err == nil {
		t.Fatal("trusted senza firma doveva essere rifiutato")
	}
	// Firma su byte sbagliati -> rifiutato.
	optsBad := opts
	optsBad.signatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("SBAGLIATO")))
	if _, err := svc.install(bin, optsBad); err == nil {
		t.Fatal("firma non valida doveva essere rifiutata")
	}
	// Firma valida -> accettato e marcato Signed.
	optsGood := opts
	optsGood.signatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, binData))
	rec, err := svc.install(bin, optsGood)
	if err != nil {
		t.Fatalf("firma valida rifiutata: %v", err)
	}
	if !rec.Signed || rec.SignerKeyID != KeyID(pub) {
		t.Fatalf("record non marcato come firmato correttamente: %+v", rec)
	}
}
