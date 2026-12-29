package netguard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"slices"
	"strings"
	"testing"
)

// conAmbito imposta l'ambito del processo per il test.
func conAmbito(t *testing.T, a *Ambito) {
	t.Helper()
	t.Cleanup(UsaAmbito(a))
}

// server ritorna un server di prova e la sua porta.
func server(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := neturl.Parse(srv.URL)
	return srv, u.Port()
}

func TestAmbitoAmmette(t *testing.T) {
	a := NuovoAmbito([]string{"web.example.com", "*.lab.example", "10.1.0.0/16", "192.0.2.7", "2001:db8::/112", "*", "10.0.0.0/8", "a b"}, AmbitoApplica)
	if got := a.Scartate(); !slices.Equal(got, []string{"*", "10.0.0.0/8", "a b"}) {
		t.Fatalf("scartate %v: * e le reti oltre /16 non si leggono, come negli ambiti della policy", got)
	}
	dentro := []string{
		"web.example.com", "WEB.Example.COM.", "web.example.com:443",
		"x.lab.example", "a.b.lab.example",
		"10.1.2.3", "10.1.2.3:22", "::ffff:10.1.2.3", "[::ffff:10.1.2.3]:80",
		"192.0.2.7", "2001:db8::5", "[2001:db8::5]:443",
	}
	for _, h := range dentro {
		if !a.Ammette(h) {
			t.Errorf("%s: doveva stare nell'ambito", h)
		}
		if err := a.Verifica(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	fuori := []string{
		"lab.example", // *.dominio non comprende il dominio
		"example.com", "evil.web.example.com", "web.example.com.evil.com",
		"10.2.0.1", "192.0.2.8", "::ffff:10.2.0.1", "2001:db8::1:0",
		"localhost", "127.0.0.1", "", "fe80::1%en0",
	}
	for _, h := range fuori {
		if a.Ammette(h) {
			t.Errorf("%s: non doveva stare nell'ambito", h)
		}
		err := a.Verifica(h)
		if !errors.Is(err, ErrBloccato) || !strings.Contains(err.Error(), "fuori dagli ambiti autorizzati") {
			t.Errorf("%s: errore %v", h, err)
		}
	}
	// Senza ambito si ammette tutto; un ambito vuoto in applica nulla.
	if !(*Ambito)(nil).Ammette("ovunque.example") {
		t.Fatal("un ambito nil deve ammettere tutto")
	}
	if NuovoAmbito(nil, AmbitoApplica).Ammette("10.1.2.3") {
		t.Fatal("un ambito vuoto non ammette nulla")
	}
	// Una modalità sconosciuta vale applica; registra non blocca.
	if NuovoAmbito(nil, "boh").Registra() || NuovoAmbito(nil, "boh").Verifica("x.example") == nil {
		t.Fatal("una modalità sconosciuta deve valere applica")
	}
	if err := NuovoAmbito(nil, AmbitoRegistra).Verifica("x.example"); err != nil {
		t.Fatalf("registra non blocca: %v", err)
	}
}

func TestUsaAmbitoRipristina(t *testing.T) {
	if AmbitoCorrente() != nil {
		t.Fatal("nessun ambito all'inizio")
	}
	a, b := NuovoAmbito(nil, AmbitoApplica), NuovoAmbito(nil, AmbitoRegistra)
	togliA := UsaAmbito(a)
	togliB := UsaAmbito(b)
	if AmbitoCorrente() != b {
		t.Fatal("vale l'ultimo")
	}
	togliB()
	if AmbitoCorrente() != a {
		t.Fatal("torna quello di prima")
	}
	togliA()
	if AmbitoCorrente() != nil {
		t.Fatal("e poi nessuno")
	}
}
