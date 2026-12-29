package netguard

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strings"
	"testing"
	"time"
)

// clientVia e' un client che usa il proxy come farebbe trivy con HTTPS_PROXY.
func clientVia(t *testing.T, p *Proxy, tlsCfg *tls.Config) *http.Client {
	t.Helper()
	u, err := neturl.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: tlsCfg},
	}
}

func avvia(t *testing.T, opz OpzioniProxy) *Proxy {
	t.Helper()
	p, err := AvviaProxy(opz)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// http.ProxyURL non salta il loopback come ProxyFromEnvironment: i bersagli
// di httptest passano davvero dal proxy.
func TestProxyCONNECTVersoHTTPS(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("la credenziale del proxy e' arrivata alla destinazione")
		}
		io.WriteString(w, "ciao")
	}))
	defer srv.Close()
	p := avvia(t, OpzioniProxy{})
	c := clientVia(t, p, srv.Client().Transport.(*http.Transport).TLSClientConfig)
	resp, err := c.Get(srv.URL + "/v2/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ciao" {
		t.Fatalf("corpo %q", b)
	}
	if st := p.Statistiche(); st.Connessioni != 1 || st.Rifiutate != 0 {
		t.Fatalf("statistiche %+v", st)
	}
}

func TestProxyForwardHTTP(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("header del proxy inoltrati: %v", r.Header)
		}
		fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI())
	}))
	defer srv.Close()
	p := avvia(t, OpzioniProxy{})
	resp, err := clientVia(t, p, nil).Get(srv.URL + "/a?b=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "GET /a?b=1" {
		t.Fatalf("corpo %q", b)
	}
}

// I metadata cloud sono rifiutati sempre: il controllo scatta prima della
// connect, quindi il test non tocca la rete.
func TestProxyRifiutaMetadata(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	p := avvia(t, OpzioniProxy{})
	c := clientVia(t, p, nil)

	resp, err := c.Get("http://169.254.169.254/latest/meta-data/iam/security-credentials/?token=segreto")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "netguard") {
		t.Fatalf("forward: %d %q", resp.StatusCode, b)
	}
	if strings.Contains(string(b), "segreto") || strings.Contains(string(b), "security-credentials") {
		t.Fatalf("la risposta cita path o query: %q", b)
	}

	if _, err := c.Get("https://169.254.169.254/"); err == nil {
		t.Fatal("CONNECT verso i metadata accettato")
	}
	st := p.Statistiche()
	if st.Rifiutate != 2 || st.Connessioni != 0 || len(st.Destinazioni) != 2 || st.Destinazioni[0] != "169.254.169.254:80" {
		t.Fatalf("statistiche %+v", st)
	}
}

// Un nome che risolve in un indirizzo vietato e' fermato sull'indirizzo
// risolto dal proxy, non sul nome: e' cio' che il controllo preventivo del
// plugin non puo' garantire.
func TestProxyBloccoStrettoSulNomeRisolto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("richiesta arrivata con il blocco stretto")
	}))
	defer srv.Close()
	t.Setenv(EnvBloccaPrivati, "1")
	p := avvia(t, OpzioniProxy{})
	_, porta, _ := net.SplitHostPort(srv.Listener.Addr().String())
	resp, err := clientVia(t, p, nil).Get("http://localhost:" + porta + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("stato %d, atteso 403", resp.StatusCode)
	}
}
