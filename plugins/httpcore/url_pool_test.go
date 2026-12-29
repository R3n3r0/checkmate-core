package httpcore

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizzaURL(t *testing.T) {
	casi := []struct {
		raw    string
		vuole  string
		errore bool
	}{
		{"esempio.com", "https://esempio.com/", false},
		{"HTTP://Esempio.COM/Path", "http://esempio.com/Path", false},
		{"https://host/a?b=1#c", "https://host/a?b=1#c", false},
		{"ftp://host/x", "", true},
		{"https://", "", true},
		{"", "", true},
	}
	for _, c := range casi {
		got, err := NormalizzaURL(c.raw, 0)
		if c.errore {
			if err == nil {
				t.Fatalf("%q: atteso errore, ottenuto %q", c.raw, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: errore inatteso %v", c.raw, err)
		}
		if got != c.vuole {
			t.Fatalf("%q: ottenuto %q, atteso %q", c.raw, got, c.vuole)
		}
	}
}

func TestNormalizzaURLLunghezza(t *testing.T) {
	lunga := "http://host/" + string(make([]byte, 20))
	if _, err := NormalizzaURL(lunga, 10); err == nil {
		t.Fatalf("atteso errore di lunghezza")
	}
}

func TestPulisciNasconde(t *testing.T) {
	if s := Pulisci(context.DeadlineExceeded); s != "tempo scaduto" {
		t.Fatalf("deadline -> %q", s)
	}
	if s := Pulisci(nil); s != "" {
		t.Fatalf("nil -> %q", s)
	}
}

func TestEseguiPoolBounded(t *testing.T) {
	var attivi, max int32
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&attivi, 1)
		for {
			old := atomic.LoadInt32(&max)
			if n <= old || atomic.CompareAndSwapInt32(&max, old, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		atomic.AddInt32(&attivi, -1)
		_, _ = w.Write([]byte("ok"))
	})
	c := clientPer(pool, Options{})
	var compiti []func(context.Context) error
	for i := 0; i < 12; i++ {
		compiti = append(compiti, func(ctx context.Context) error {
			_, err := c.FetchPagina(ctx, srv.URL, 0)
			return err
		})
	}
	if err := c.Esegui(context.Background(), 3, compiti); err != nil {
		t.Fatalf("Esegui: %v", err)
	}
	if m := atomic.LoadInt32(&max); m > 3 {
		t.Fatalf("paralleli massimi = %d, atteso <= 3", m)
	}
}

func TestEseguiPropagaErrore(t *testing.T) {
	voluto := errors.New("fallito")
	c := New(Options{})
	compiti := []func(context.Context) error{
		func(context.Context) error { return nil },
		func(context.Context) error { return voluto },
		func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
	}
	if err := c.Esegui(context.Background(), 2, compiti); err == nil {
		t.Fatalf("atteso un errore propagato")
	}
}
