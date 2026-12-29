package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// --- protocollo, chiavi e raggiungibilita' ---

func TestTLSLegacyAccettato(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}}), tls.VersionTLS10, tls.VersionTLS12)

	out := esegui(t, cfgLocale(porta, ""), nil)
	fs := findingPerChiave(t, out)
	for _, k := range []string{"tls1.0", "tls1.1"} {
		f := fs[fmt.Sprintf("%s:%d", k, porta)]
		if f == nil || f["severity"] != "medium" || f["kind"] != "tls-protocol" {
			t.Errorf("%s = %v", k, f)
		}
	}
	if out.Data["result"].(map[string]any)["tls_version"] != "TLS 1.2" {
		t.Errorf("la versione negoziata resta la piu' alta: %v", out.Data["result"].(map[string]any)["tls_version"])
	}
}

// Un server fermo a TLS 1.0 consegna comunque il certificato.
func TestServerSoloTLS10(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}}), tls.VersionTLS10, tls.VersionTLS10)
	out := esegui(t, cfgLocale(porta, ""), nil)
	res := out.Data["result"].(map[string]any)
	if res["tls_version"] != "TLS 1.0" {
		t.Fatalf("tls_version = %v (%v)", res["tls_version"], res["error"])
	}
	if fs := findingPerChiave(t, out); fs[fmt.Sprintf("tls1.0:%d", porta)] == nil {
		t.Errorf("TLS 1.0 non segnalato: %v", fs)
	}
}

func TestChiaveDeboleEFirmaSHA1(t *testing.T) {
	c := nuovaCA(t)
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cert := foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}, chiave: k})
	x, _ := x509.ParseCertificate(cert.Certificate[0])
	// crypto/x509 non emette piu' firme SHA-1: l'algoritmo dichiarato si
	// altera sulla copia analizzata, che e' cio' che il controllo legge.
	x.SignatureAlgorithm = x509.SHA1WithRSA

	v := verifica{Host: "esempio.it", Porta: 443, SNI: "localhost", GiorniAvviso: 30, Ora: time.Now(), Radici: c.radici()}
	res := map[string]any{}
	racc := &raccolta{}
	ValutaCertificati(v, []*x509.Certificate{x, c.cert}, res, racc)

	perChiave := map[string]plugincontract.Finding{}
	for _, f := range racc.findings {
		perChiave[f.Key] = f
		if !f.Normalize() {
			t.Errorf("finding non valido: %+v", f)
		}
	}
	if f, ok := perChiave["weak-key"]; !ok || f.Severity != plugincontract.SeverityHigh || !strings.Contains(f.Title, "RSA 1024") {
		t.Errorf("weak-key = %+v", f)
	}
	if f, ok := perChiave["weak-signature"]; !ok || f.Severity != plugincontract.SeverityMedium || !strings.Contains(f.Title, "SHA1") {
		t.Errorf("weak-signature = %+v", f)
	}
	// Sulla 443 la chiave e' il nome nudo.
	if _, ok := perChiave["expiry"]; !ok {
		t.Errorf("manca expiry: %v", perChiave)
	}
	if res["key_bits"] != 1024 {
		t.Errorf("key_bits = %v", res["key_bits"])
	}
	// La radice autofirmata in coda non si valuta: la sua firma non conta.
	if ev := perChiave["weak-signature"].Evidence["certificates"].([]any); len(ev) != 1 {
		t.Errorf("certificati con firma debole = %v", ev)
	}
}

func TestMD5Grave(t *testing.T) {
	if debole, grave := firmaDebole(x509.MD5WithRSA); !debole || !grave {
		t.Fatal("MD5 deve essere debole e grave")
	}
	if debole, _ := firmaDebole(x509.SHA256WithRSA); debole {
		t.Fatal("SHA-256 non e' debole")
	}
}

// Un servizio irraggiungibile e' un risultato, non un guasto, e non emette
// findings: non si e' verificato nulla.
func TestIrraggiungibile(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	porta := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	out := esegui(t, fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"timeout_ms":1000}`, porta), nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != false || res["error"] == nil {
		t.Fatalf("risultato = %v", res)
	}
	if _, c := out.Data[plugincontract.FindingsPort]; c {
		t.Error("senza handshake l'uscita findings non deve emettere")
	}
}

func TestMetadataBloccati(t *testing.T) {
	out := esegui(t, `{"host":"169.254.169.254","timeout_ms":1000}`, nil)
	res := out.Data["result"].(map[string]any)
	if !strings.Contains(fmt.Sprint(res["error"]), "netguard") {
		t.Fatalf("atteso il blocco di netguard: %v", res)
	}
}
