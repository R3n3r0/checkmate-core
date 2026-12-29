package httpcore

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// serverMux avvia un server TLS con piu' rotte interne (redirect locali) e
// ritorna anche il pool che lo riconosce.
func serverMux(t *testing.T) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/vai-locale", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/arrivo", http.StatusFound)
	})
	mux.HandleFunc("/arrivo", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("arrivato"))
	})
	mux.HandleFunc("/ciclo", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ciclo", http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	return srv, p
}

func TestRedirectNessuno(t *testing.T) {
	altro, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("destinazione"))
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, altro.URL, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	pool.AddCert(srv.Certificate())

	c := clientPer(pool, Options{Redirect: RedirectNessuno})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != http.StatusFound {
		t.Fatalf("doveva fermarsi al 302, status=%d", r.Status)
	}
	if len(r.Hops) != 0 {
		t.Fatalf("nessun hop atteso, hop=%v", r.Hops)
	}
}

func TestRedirectStessoHostNonSegueAltrove(t *testing.T) {
	// Il redirect punta a un host diverso: va fermato prima di connettersi,
	// quindi l'host finto non deve nemmeno esistere.
	srv, pool := serverTLS(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://altro.esempio.invalid/", http.StatusFound)
	})
	c := clientPer(pool, Options{Redirect: RedirectStessoHost})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != http.StatusFound {
		t.Fatalf("un redirect verso un altro host non va seguito, status=%d", r.Status)
	}
}

func TestRedirectStessoHostSegueLocale(t *testing.T) {
	srv, pool := serverMux(t)
	c := clientPer(pool, Options{Redirect: RedirectStessoHost})
	r, err := c.FetchPagina(context.Background(), srv.URL+"/vai-locale", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != 200 || string(r.Body) != "arrivato" {
		t.Fatalf("doveva seguire il redirect locale, status=%d body=%q", r.Status, r.Body)
	}
	if len(r.Hops) != 1 {
		t.Fatalf("atteso 1 hop, hop=%v", r.Hops)
	}
}

func TestRedirectStessaOrigineFermaAltraPorta(t *testing.T) {
	altro, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("destinazione"))
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, altro.URL+"/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	pool.AddCert(srv.Certificate())

	// altro ha lo stesso host (127.0.0.1) ma un'altra porta: e' un'altra
	// origine, quindi RedirectStessaOrigine non lo deve seguire.
	c := clientPer(pool, Options{Redirect: RedirectStessaOrigine})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != http.StatusFound || len(r.Hops) != 0 {
		t.Fatalf("un'altra porta e' un'altra origine: status=%d hop=%v", r.Status, r.Hops)
	}
}

func TestRedirectStessaOrigineSegueLocale(t *testing.T) {
	srv, pool := serverMux(t)
	c := clientPer(pool, Options{Redirect: RedirectStessaOrigine})
	r, err := c.FetchPagina(context.Background(), srv.URL+"/vai-locale", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != 200 || string(r.Body) != "arrivato" || len(r.Hops) != 1 {
		t.Fatalf("doveva seguire il redirect locale, status=%d body=%q hop=%v", r.Status, r.Body, r.Hops)
	}
}

func TestRedirectSeguiRispettaMax(t *testing.T) {
	srv, pool := serverMux(t)
	c := clientPer(pool, Options{Redirect: RedirectSegui, MaxRedirect: 1})
	// /ciclo redirige all'infinito su /ciclo: con MaxRedirect 1 ci si ferma
	// senza errore, restituendo l'ultima risposta 302.
	r, err := c.FetchPagina(context.Background(), srv.URL+"/ciclo", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != http.StatusFound {
		t.Fatalf("doveva fermarsi a MaxRedirect, status=%d", r.Status)
	}
	if len(r.Hops) != 1 {
		t.Fatalf("atteso 1 hop seguito prima dello stop, hop=%v", r.Hops)
	}
}

func TestRedirectScopo(t *testing.T) {
	srv, pool := serverMux(t)

	// In ambito: si segue il redirect locale.
	c := clientPer(pool, Options{Redirect: RedirectScopo, InAmbito: func(*url.URL) bool { return true }})
	r, err := c.FetchPagina(context.Background(), srv.URL+"/vai-locale", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != 200 || string(r.Body) != "arrivato" {
		t.Fatalf("in ambito deve seguire, status=%d body=%q", r.Status, r.Body)
	}

	// Fuori ambito: ci si ferma all'ultima risposta.
	c2 := clientPer(pool, Options{Redirect: RedirectScopo, InAmbito: func(*url.URL) bool { return false }})
	r2, err := c2.FetchPagina(context.Background(), srv.URL+"/vai-locale", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r2.Status != http.StatusFound {
		t.Fatalf("fuori ambito non deve seguire, status=%d", r2.Status)
	}

	// Senza InAmbito non si segue nulla.
	c3 := clientPer(pool, Options{Redirect: RedirectScopo})
	r3, err := c3.FetchPagina(context.Background(), srv.URL+"/vai-locale", 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r3.Status != http.StatusFound {
		t.Fatalf("senza InAmbito non si segue, status=%d", r3.Status)
	}
}

func TestStessoSito(t *testing.T) {
	if !stessoSito("www.esempio.com", "api.esempio.com", nil) {
		t.Fatalf("stessi eTLD+1 devono combaciare")
	}
	if stessoSito("www.esempio.com", "www.altro.com", nil) {
		t.Fatalf("eTLD+1 diversi non devono combaciare")
	}
	if !stessoSito("cdn.fastly.net", "www.esempio.com", []string{"fastly.net"}) {
		t.Fatalf("la CDN allowlist deve ammettere il sottodominio")
	}
}
