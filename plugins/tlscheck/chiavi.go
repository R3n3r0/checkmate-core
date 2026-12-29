package main

import (
	"crypto/dsa" //nolint:staticcheck // serve solo a riconoscere le chiavi DSA dei certificati
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

func nomiAlternativi(c *x509.Certificate) []string {
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func autofirmato(c *x509.Certificate) bool {
	return c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil
}

func descriviChiave(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	}
	return "sconosciuta", 0
}

func chiaveDebole(tipo string, bit int) bool {
	switch tipo {
	case "RSA":
		return bit < minBitRSA
	case "ECDSA":
		return bit < minBitEC
	case "DSA":
		return true
	}
	return false
}

// firmaDebole dice se l'algoritmo e' debole, e se lo e' gravemente (MD5/MD2).
func firmaDebole(a x509.SignatureAlgorithm) (debole, grave bool) {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		return true, true
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true, false
	}
	return false, false
}

// pulisci riporta il motivo di un blocco di netguard senza cio' che lo precede.
func pulisci(err error) string {
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
