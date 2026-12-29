package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// pki e' una CA di prova con un certificato foglia per 127.0.0.1.
type pki struct {
	ca, foglia     *x509.Certificate
	chiaveCA       *rsa.PrivateKey
	chiaveFoglia   *rsa.PrivateKey
	certificatoTLS tls.Certificate
}

func nuovaPKI(t *testing.T, crlURL string) *pki {
	t.Helper()
	p := &pki{}
	var err error
	if p.chiaveCA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if p.chiaveFoglia, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	tca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA di prova"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tca, tca, &p.chiaveCA.PublicKey, p.chiaveCA)
	if err != nil {
		t.Fatal(err)
	}
	p.ca, _ = x509.ParseCertificate(der)
	tf := &x509.Certificate{
		SerialNumber: big.NewInt(4242), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if crlURL != "" {
		tf.CRLDistributionPoints = []string{crlURL}
	}
	derF, err := x509.CreateCertificate(rand.Reader, tf, p.ca, &p.chiaveFoglia.PublicKey, p.chiaveCA)
	if err != nil {
		t.Fatal(err)
	}
	p.foglia, _ = x509.ParseCertificate(derF)
	p.certificatoTLS = tls.Certificate{Certificate: [][]byte{derF, der}, PrivateKey: p.chiaveFoglia, Leaf: p.foglia}
	return p
}

func (p *pki) crl(t *testing.T, revocati ...*big.Int) []byte {
	t.Helper()
	var voci []x509.RevocationListEntry
	for _, s := range revocati {
		voci = append(voci, x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: voci,
	}, p.ca, p.chiaveCA)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// serverTLS accetta connessioni e fa l'handshake con cfg; prima chiama
// preambolo (STARTTLS) se c'e'.
func serverTLS(t *testing.T, cfg *tls.Config, preambolo func(net.Conn) bool) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if preambolo != nil && !preambolo(c) {
					return
				}
				tc := tls.Server(c, cfg)
				_ = tc.Handshake()
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func cfgDebole(p *pki) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{p.certificatoTLS}, MinVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	}
}

func esegui(t *testing.T, cfg string) plugincontract.Output {
	t.Helper()
	out, err := tlsdeep{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findingsDi(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		b, _ := json.Marshal(out.Data["result"])
		t.Fatalf("uscita findings assente: %s", b)
	}
	m := map[string]map[string]any{}
	for _, x := range v.([]any) {
		f := x.(map[string]any)
		m[f["kind"].(string)+" "+f["key"].(string)] = f
	}
	return m
}

func chiavi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// smtp e' un preambolo SMTP minimo con STARTTLS.
func smtp(c net.Conn) bool {
	br := bufio.NewReader(c)
	c.Write([]byte("220 prova ESMTP\r\n"))
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "EHLO") {
		return false
	}
	c.Write([]byte("250-prova\r\n250-PIPELINING\r\n250 STARTTLS\r\n"))
	if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "STARTTLS") {
		return false
	}
	c.Write([]byte("220 vai\r\n"))
	return true
}
