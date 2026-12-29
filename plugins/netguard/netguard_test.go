package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestVerificaDefault(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	bloccati := []string{
		"169.254.169.254", "169.254.0.1", "fe80::1", "fe80::1%en0",
		"fd00:ec2::254", "100.100.100.200",
		"::ffff:169.254.169.254", // IPv4 mappato in IPv6
		"64:ff9b::a9fe:a9fe",     // NAT64 verso 169.254.169.254
	}
	for _, s := range bloccati {
		if err := Verifica(netip.MustParseAddr(s)); !errors.Is(err, ErrBloccato) {
			t.Errorf("%s: atteso blocco, ottenuto %v", s, err)
		}
	}
	// Per default la rete interna resta raggiungibile: e' cio' che uno
	// scanner deve poter fare.
	ammessi := []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd00::1", "8.8.8.8", "2001:db8::1"}
	for _, s := range ammessi {
		if err := Verifica(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s: doveva essere ammesso, ottenuto %v", s, err)
		}
	}
}

func TestVerificaBloccoStretto(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "1")
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd00::1", "0.0.0.0", "::"} {
		if err := Verifica(netip.MustParseAddr(s)); !errors.Is(err, ErrBloccato) {
			t.Errorf("%s: atteso blocco con %s=1, ottenuto %v", s, EnvBloccaPrivati, err)
		}
	}
	if err := Verifica(netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Errorf("indirizzo pubblico bloccato: %v", err)
	}
}

func TestControllaIndirizzoNonIP(t *testing.T) {
	if err := Controlla("tcp", "esempio.it:80", nil); !errors.Is(err, ErrBloccato) {
		t.Fatalf("un indirizzo non IP deve essere rifiutato, ottenuto %v", err)
	}
	if err := Controlla("tcp", "[::1]:80", nil); err != nil {
		t.Fatalf("loopback IPv6 rifiutato per default: %v", err)
	}
}

// Il blocco scatta prima della connect: non serve che l'indirizzo esista.
func TestDialerRifiutaMetadata(t *testing.T) {
	_, err := Dialer(time.Second).DialContext(context.Background(), "tcp", "169.254.169.254:80")
	if !errors.Is(err, ErrBloccato) {
		t.Fatalf("atteso ErrBloccato, ottenuto %v", err)
	}
}

func TestClientAmmetteLoopbackPerDefault(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	resp, err := Client(5 * time.Second).Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback rifiutato per default: %v", err)
	}
	resp.Body.Close()
}

func TestClientBloccoStrettoRifiutaLoopback(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, err := Client(5 * time.Second).Get(srv.URL)
	if !errors.Is(err, ErrBloccato) {
		t.Fatalf("atteso ErrBloccato, ottenuto %v", err)
	}
}

// Un server ammesso che rimanda ai metadata non deve fare da trampolino: il
// redirect ridialoga e ripassa dal controllo.
func TestClientRedirectVersoMetadata(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Client(5 * time.Second).Get(srv.URL)
	if !errors.Is(err, ErrBloccato) {
		t.Fatalf("redirect verso i metadata non bloccato: %v", err)
	}
}

func TestClientLimitaIRedirect(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/ancora", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Client(5 * time.Second).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "troppi redirect") {
		t.Fatalf("atteso errore sui redirect, ottenuto %v", err)
	}
}

func TestOscuraESenzaURL(t *testing.T) {
	if got := Oscura("https://utente:pw@hooks.slack.com/services/T0/B0/SEGRETO?x=1"); got != "https://hooks.slack.com" {
		t.Fatalf("Oscura: %q", got)
	}
	if got := Oscura("non una url"); strings.Contains(got, "non una url") {
		t.Fatalf("Oscura riporta il valore: %q", got)
	}
	_, err := http.Get("http://127.0.0.1:1/SEGRETO")
	if err == nil {
		t.Skip("porta 1 inaspettatamente aperta")
	}
	if strings.Contains(SenzaURL(err).Error(), "SEGRETO") {
		t.Fatalf("SenzaURL lascia la URL: %v", SenzaURL(err))
	}
}
