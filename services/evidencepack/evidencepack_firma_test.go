package evidencepack

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"strings"
	"testing"
)

func TestPacchettoFirmatoEVerificabile(t *testing.T) {
	e := nuovoExecutor(&sorgenteFinta{finding: fixtureFinding()})
	out := esegui(t, e, `{"framework":"nis2","period_days":90}`, nil)
	file := apri(t, out)
	for _, n := range []string{fileLeggimi, fileSintesi, fileControlli, fileAperti, fileRisolti, fileAccettati, fileSLA, fileRun, fileCopertura, fileManifest, fileFirma} {
		if len(file[n]) == 0 {
			t.Errorf("%s assente o vuoto", n)
		}
	}
	if !bytes.HasPrefix(file[fileSintesi], []byte("%PDF-")) {
		t.Fatal("sintesi.pdf non è un PDF")
	}

	// La firma verifica il manifest con la chiave pubblica dell'API.
	pub, err := e.Firma.Pubblica()
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(pub.PEM))
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(k.(ed25519.PublicKey), file[fileManifest], file[fileFirma]) {
		t.Fatal("firma del manifest non valida")
	}
	alterato := bytes.Replace(file[fileManifest], []byte("nis2"), []byte("NIS2"), 1)
	if ed25519.Verify(k.(ed25519.PublicKey), alterato, file[fileFirma]) {
		t.Fatal("firma valida su un manifest alterato")
	}

	// Ogni file del manifest ha il suo SHA-256.
	var man manifestPacchetto
	if err := json.Unmarshal(file[fileManifest], &man); err != nil {
		t.Fatal(err)
	}
	if man.Format != FormatoManifest || man.Signature.KeyID != pub.KeyID || man.FrameworkID != "nis2" || len(man.Files) != 9 {
		t.Fatalf("manifest: %+v", man)
	}
	for _, v := range man.Files {
		h := sha256.Sum256(file[v.Name])
		if hex.EncodeToString(h[:]) != v.SHA256 || v.Size != len(file[v.Name]) {
			t.Errorf("%s: SHA-256 o dimensione diversi dal manifest", v.Name)
		}
	}
	res := out.Data[PortResult].(map[string]any)
	h := sha256.Sum256(file[fileManifest])
	if res["manifest_sha256"] != hex.EncodeToString(h[:]) || res["key_id"] != pub.KeyID {
		t.Fatalf("result: %v", res)
	}
	if !strings.Contains(out.Data[PortReport].(string), "non una certificazione") ||
		!strings.Contains(string(file[fileLeggimi]), "openssl pkeyutl -verify") {
		t.Fatal("avvertenza o istruzioni di verifica assenti")
	}
	// La chiave privata non è nel pacchetto né nell'uscita.
	priv, _ := e.Firma.chiave()
	seme := base64.StdEncoding.EncodeToString(priv.Seed())
	tutto, _ := json.Marshal(out.Data)
	for n, b := range file {
		if bytes.Contains(b, priv.Seed()) || strings.Contains(string(b), seme) {
			t.Fatalf("seme della chiave in %s", n)
		}
	}
	if strings.Contains(string(tutto), seme) {
		t.Fatal("seme della chiave nell'uscita")
	}
}

func TestErroriEContesto(t *testing.T) {
	e := nuovoExecutor(&sorgenteFinta{err: errors.New("database: password=segreta")})
	_, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(`{"framework":"nis2"}`)})
	if !errors.Is(err, errLettura) || strings.Contains(err.Error(), "segreta") {
		t.Fatalf("errore: %v", err)
	}
	e = nuovoExecutor(&sorgenteFinta{finding: fixtureFinding()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.Execute(ctx, ID, plugincontract.Input{Config: json.RawMessage(`{"framework":"nis2"}`)}); !errors.Is(err, context.Canceled) {
		t.Fatalf("contesto annullato: %v", err)
	}
	e.Firma = NuovoFirmatario(func() ([]byte, error) { return nil, errors.New("/data/secret.key: permesso negato") })
	_, err = e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(`{"framework":"nis2"}`)})
	if err == nil || strings.Contains(err.Error(), "secret.key") {
		t.Fatalf("errore della chiave: %v", err)
	}
	e.Firma = nil
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(`{"framework":"nis2"}`)}); err == nil {
		t.Fatal("senza firmatario il nodo deve fallire")
	}
}

func TestConfigRifiutata(t *testing.T) {
	for _, c := range []string{
		`{}`, `{"framework":"sox"}`, `{"framework":"nis2","period_days":400}`, `{"framework":"nis2","period_days":-1}`,
		`{"framework":"nis2","workflow_ids":[0]}`, `{"framework":"nis2","tag":"a b"}`, `{"framework":"nis2","max_findings":30000}`,
		`{"framework":"nis2","evidence_bytes":4096}`, `{"framework":"nis2","max_attachment_bytes":100}`, `{"framework":"nis2","x":1}`,
		`{"framework":"nis2","title":"` + strings.Repeat("a", 151) + `"}`,
	} {
		if _, err := parseConfig(json.RawMessage(c)); err == nil {
			t.Errorf("accettata: %s", c)
		}
	}
	imp, err := parseConfig(json.RawMessage(`{"framework":" DORA ","evidence_bytes":0}`))
	if err != nil || imp.framework != "dora" || imp.giorni != DefaultPeriodDays || imp.evidenza != 0 || !strings.Contains(imp.titolo, "DORA") {
		t.Fatalf("default: %+v %v", imp, err)
	}
}

func TestDecoratore(t *testing.T) {
	r := &registroFinto{}
	e := New(r)
	if _, err := e.Execute(context.Background(), "altro@subprocess", plugincontract.Input{}); err != nil || len(r.chiamate) != 1 {
		t.Fatal("delega al registry")
	}
	l := e.List()
	if len(l) != 3 || l[0].ID != "altro@subprocess" || l[1].ID != ID {
		t.Fatalf("List: %v", l)
	}
	if m, ok := e.ManifestOf(ID); !ok || m.Name != Nome {
		t.Fatal("ManifestOf")
	}
	if err := e.ValidaConfig(ID, json.RawMessage(`{"framework":"x"}`)); err == nil {
		t.Fatal("ValidaConfig")
	}
	if e.ChiamateParallele(ID) != 1 {
		t.Fatal("ChiamateParallele")
	}
}

func TestEsempi(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw)
		return err
	})
}
