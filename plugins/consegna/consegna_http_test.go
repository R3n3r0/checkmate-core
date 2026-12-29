package consegna

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/plugins/netguard"
)

func clientProva(t *testing.T) *http.Client {
	t.Helper()
	c, err := Client(OpzioniTLS{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func get(url string) func(context.Context) (*http.Request, error) {
	return func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	}
}

func TestChiamataRitentaSu429E5xx(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Write([]byte(`ok`))
		}
	}))
	defer srv.Close()
	r, err := Chiamata{Client: clientProva(t), Tentativi: 3, Idempotente: true}.Esegui(context.Background(), get(srv.URL))
	if err != nil || r.Status != 200 || r.Tentativi != 3 || string(r.Corpo) != "ok" {
		t.Fatalf("%+v %v", r, err)
	}

	// Non idempotente: un 502 non si ritenta (la creazione potrebbe essere avvenuta).
	n.Store(1)
	r, err = Chiamata{Client: clientProva(t), Tentativi: 3}.Esegui(context.Background(), get(srv.URL))
	if err != nil || r.Status != http.StatusBadGateway || n.Load() != 2 {
		t.Fatalf("non idempotente ritentato: %+v %v (richieste %d)", r, err, n.Load())
	}

	// Tentativi esauriti: resta l'ultimo status.
	sempre := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer sempre.Close()
	r, err = Chiamata{Client: clientProva(t), Tentativi: 2}.Esegui(context.Background(), get(sempre.URL))
	if err != nil || r.Status != http.StatusServiceUnavailable || r.Tentativi != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestChiamataTettoERedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
			return
		}
		w.Write([]byte(strings.Repeat("x", 2000)))
	}))
	defer srv.Close()
	if _, err := (Chiamata{Client: clientProva(t), MaxCorpo: 1000}).Esegui(context.Background(), get(srv.URL)); err == nil {
		t.Fatal("risposta oltre il tetto accettata")
	}
	r, err := Chiamata{Client: clientProva(t)}.Esegui(context.Background(), get(srv.URL+"/redir"))
	if err != nil || r.Status != http.StatusFound {
		t.Fatalf("redirect seguito: %+v %v", r, err)
	}
	if e := ErroreStatus("op", r); !errors.Is(e, ErrRedirect) {
		t.Fatalf("errore del redirect: %v", e)
	}
}

func TestChiamataSenzaSegretiNegliErrori(t *testing.T) {
	// Connessione rifiutata: l'errore non deve contenere la URL col token.
	_, err := Chiamata{Client: clientProva(t), Tentativi: 2}.Esegui(context.Background(),
		get("http://127.0.0.1:1/hook/T0KEN?k=SEGRETO"))
	if err == nil || strings.Contains(err.Error(), "SEGRETO") || strings.Contains(err.Error(), "T0KEN") {
		t.Fatalf("errore con segreti: %v", err)
	}
	// Metadata cloud: bloccato, riconoscibile con errors.Is.
	_, err = Chiamata{Client: clientProva(t)}.Esegui(context.Background(), get("http://169.254.169.254/latest/"))
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("metadata non bloccati: %v", err)
	}
	// Corpo d'errore che riflette il token.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("token non valido: " + r.Header.Get("Authorization")))
	}))
	defer srv.Close()
	r, err := Chiamata{Client: clientProva(t)}.Esegui(context.Background(), func(ctx context.Context) (*http.Request, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		req.Header.Set("Authorization", "Bearer SEGRETISSIMO")
		return req, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if e := ErroreStatus("op", r, "SEGRETISSIMO"); strings.Contains(e.Error(), "SEGRETISSIMO") {
		t.Fatalf("token riflesso nell'errore: %v", e)
	}
}

func TestChiamataBloccoStretto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	_, err := Chiamata{Client: clientProva(t), Tentativi: 3, Idempotente: true}.Esegui(context.Background(), get(srv.URL))
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("loopback non bloccato con il blocco stretto: %v", err)
	}
}
