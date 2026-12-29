package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	neturl "net/url"
	"strings"
	"testing"
	"time"
)

func TestNameserverDiSistema(t *testing.T) {
	orig := nameserverDiSistema
	nameserverDiSistema = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.53")} }
	t.Cleanup(func() { nameserverDiSistema = orig })
	conAmbito(t, NuovoAmbito([]string{"web.example.com"}, AmbitoApplica))
	a := AmbitoCorrente()
	if !ammesso(context.Background(), a, "127.0.0.53:53", "127.0.0.53") {
		t.Fatal("il resolver di sistema sulla porta 53 è sempre ammesso")
	}
	if ammesso(context.Background(), a, "127.0.0.53:80", "127.0.0.53") || ammesso(context.Background(), a, "8.8.8.8:53", "8.8.8.8") {
		t.Fatal("solo il resolver di sistema e solo sulla 53")
	}
	if got := leggiNameserver("testdata/inesistente"); got != nil {
		t.Fatalf("resolv.conf mancante: %v", got)
	}
}

// Un redirect verso un host fuori si rifiuta, con Client (LimitaRedirect)
// e anche con un client che segue i redirect da sé sul Transport (Dialer).
func TestRedirectFuoriAmbito(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	_, portaB := server(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "B") })
	srvA, _ := server(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+portaB+"/", http.StatusFound)
	})
	conAmbito(t, NuovoAmbito([]string{"127.0.0.1"}, AmbitoApplica))
	_, err := Client(5 * time.Second).Get(srvA.URL)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "redirect verso localhost rifiutato: fuori dagli ambiti autorizzati") {
		t.Fatalf("redirect con Client: %v", err)
	}
	c := &http.Client{Transport: Transport(), Timeout: 5 * time.Second}
	_, err = c.Get(srvA.URL)
	if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "connessione a localhost rifiutata") {
		t.Fatalf("redirect con il solo Transport: %v", err)
	}
	// In registra il redirect passa.
	conAmbito(t, NuovoAmbito([]string{"127.0.0.1"}, AmbitoRegistra))
	resp, err := Client(5 * time.Second).Get(srvA.URL)
	if err != nil {
		t.Fatalf("registra: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "B" {
		t.Fatalf("registra: corpo %q", b)
	}
}

func TestDialTLSContextConAmbito(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	u, _ := neturl.Parse(srv.URL)
	conAmbito(t, NuovoAmbito([]string{"localhost", "127.0.0.1", "::1"}, AmbitoApplica))
	c, err := Dialer(time.Second).DialTLSContext(context.Background(), "tcp", "localhost:"+u.Port(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // server di prova
	if err != nil {
		t.Fatal(err)
	}
	if c.ConnectionState().ServerName != "localhost" {
		t.Fatalf("SNI %q", c.ConnectionState().ServerName)
	}
	c.Close()
	if _, err := Dialer(time.Second).DialTLSContext(context.Background(), "tcp", "altro.invalid:443", nil); !errors.Is(err, ErrBloccato) {
		t.Fatalf("TLS verso un nome fuori: %v", err)
	}
}
