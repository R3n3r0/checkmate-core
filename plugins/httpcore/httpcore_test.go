package httpcore

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// serverTLS avvia un server TLS di test e ritorna un pool di radici che lo
// riconosce, da iniettare in Options.RootCAs.
func serverTLS(t *testing.T, h http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	return srv, p
}

// clientPer crea un Client che si fida del server di test.
func clientPer(pool *x509.CertPool, opt Options) *Client {
	opt.RootCAs = pool
	return New(opt)
}
