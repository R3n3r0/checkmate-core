package consegna

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMappaELista(t *testing.T) {
	var c struct {
		M Mappa `json:"m"`
		L Lista `json:"l"`
	}
	if err := json.Unmarshal([]byte(`{"m":"Critical=Highest, high = High","l":"a, b,,c"}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.M["critical"] != "Highest" || c.M["high"] != "High" || len(c.L) != 3 {
		t.Fatalf("%+v", c)
	}
	if err := json.Unmarshal([]byte(`{"m":{"LOW":"Low"},"l":["x"]}`), &c); err != nil || c.M["low"] != "Low" {
		t.Fatalf("%+v %v", c, err)
	}
	if err := json.Unmarshal([]byte(`{"m":"senzauguale"}`), &c); err == nil {
		t.Fatal("coppia non valida accettata")
	}
	var cfg struct {
		A int `json:"a"`
	}
	if err := LeggiConfig(json.RawMessage(`{"a":1,"b":2}`), &cfg); err == nil {
		t.Fatal("campo sconosciuto accettato")
	}
}

// scriviCA genera una CA autofirmata e ne scrive il PEM.
func scriviCA(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "prova"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLeggiCA(t *testing.T) {
	p := scriviCA(t)
	if _, err := LeggiCA(p); err != nil {
		t.Fatal(err)
	}
	vuoto := filepath.Join(t.TempDir(), "vuoto.pem")
	os.WriteFile(vuoto, []byte("niente"), 0o600)
	for _, x := range []string{"relativo.pem", "/non/esiste.pem", vuoto, filepath.Dir(p), "/tmp/../etc/passwd"} {
		if _, err := LeggiCA(x); err == nil {
			t.Errorf("%s: doveva fallire", x)
		}
	}
	cfg, err := ConfigTLS(OpzioniTLS{CAFile: p, ServerName: "siem.example.com"})
	if err != nil || cfg.RootCAs == nil || cfg.InsecureSkipVerify || cfg.ServerName != "siem.example.com" {
		t.Fatalf("%+v %v", cfg, err)
	}
}
