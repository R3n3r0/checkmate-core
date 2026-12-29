package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// --- certificati e server di prova ---

type ca struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func nuovaCA(t *testing.T) ca {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CA di prova"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{cert: c, key: k}
}

func (c ca) radici() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

type opzioniFoglia struct {
	nomi      []string
	ip        []net.IP
	notBefore time.Time
	notAfter  time.Time
	chiave    crypto.Signer
}

// foglia emette un certificato firmato dalla CA (o autofirmato se c e' nil).
func foglia(t *testing.T, c *ca, o opzioniFoglia) tls.Certificate {
	t.Helper()
	k := o.chiave
	if k == nil {
		var err error
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "servizio di prova"},
		NotBefore:    o.notBefore,
		NotAfter:     o.notAfter,
		DNSNames:     o.nomi,
		IPAddresses:  o.ip,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	padre, firmatario := tpl, k
	if c != nil {
		padre, firmatario = c.cert, c.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, padre, k.Public(), firmatario)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// serverTLS accetta handshake su 127.0.0.1 con le versioni indicate e ritorna
// la porta.
func serverTLS(t *testing.T, cert tls.Certificate, minV, maxV uint16) int {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minV, MaxVersion: maxV}
	if minV < tls.VersionTLS12 {
		// Come per il client, il server di Go offre le suite legacy solo se
		// elencate esplicitamente.
		cfg.CipherSuites = suitePer(minV)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func conRadici(t *testing.T, p *x509.CertPool) {
	t.Helper()
	originale := radiciDiSistema
	radiciDiSistema = p
	t.Cleanup(func() { radiciDiSistema = originale })
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := tlscheck{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findingPerChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		m[f["key"].(string)] = f
	}
	return m
}

func cfgLocale(porta int, extra string) string {
	return fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"sni":"localhost","timeout_ms":3000%s}`, porta, extra)
}
