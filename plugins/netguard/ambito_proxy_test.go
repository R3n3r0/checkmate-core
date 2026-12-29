package netguard

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Il proxy dell'esecuzione applica il suo ambito a CONNECT e forward, e non
// guarda l'ambito del processo.
func TestProxyConAmbito(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	tsrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer tsrv.Close()
	tlsCfg := tsrv.Client().Transport.(*http.Transport).TLSClientConfig
	// L'ambito del processo ammetterebbe tutto: non conta per il proxy.
	conAmbito(t, NuovoAmbito([]string{"127.0.0.1"}, AmbitoApplica))

	p := avvia(t, OpzioniProxy{Ambito: NuovoAmbito([]string{"10.1.0.0/16"}, AmbitoApplica)})
	c := clientVia(t, p, tlsCfg)
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "connessione a 127.0.0.1 rifiutata: fuori dagli ambiti autorizzati") {
		t.Fatalf("forward fuori: %d %q", resp.StatusCode, b)
	}
	if _, err := c.Get(tsrv.URL); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("CONNECT fuori: %v", err)
	}
	if st := p.Statistiche(); st.Rifiutate != 2 || st.Connessioni != 0 {
		t.Fatalf("statistiche %+v", st)
	}

	// Nell'ambito passa.
	p = avvia(t, OpzioniProxy{Ambito: NuovoAmbito([]string{"127.0.0.1"}, AmbitoApplica)})
	c = clientVia(t, p, tlsCfg)
	for _, u := range []string{srv.URL, tsrv.URL} {
		resp, err := c.Get(u)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s nell'ambito: %v", u, err)
		}
		resp.Body.Close()
	}

	// In registra passa e si conta.
	p = avvia(t, OpzioniProxy{Ambito: NuovoAmbito([]string{"10.1.0.0/16"}, AmbitoRegistra)})
	c = clientVia(t, p, tlsCfg)
	for _, u := range []string{srv.URL, tsrv.URL} {
		resp, err := c.Get(u)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s in registra: %v", u, err)
		}
		resp.Body.Close()
	}
	if st := p.Statistiche(); st.Rifiutate != 0 || st.FuoriAmbito != 2 || !slices.Equal(st.DestinazioniFuoriAmbito, []string{"127.0.0.1"}) {
		t.Fatalf("statistiche in registra %+v", st)
	}
}

// Senza ambito il proxy fa come prima anche se il processo ne ha uno.
func TestProxySenzaAmbito(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	conAmbito(t, NuovoAmbito(nil, AmbitoApplica))
	p := avvia(t, OpzioniProxy{})
	resp, err := clientVia(t, p, nil).Get(srv.URL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("senza ambito: %v", err)
	}
	resp.Body.Close()
}
