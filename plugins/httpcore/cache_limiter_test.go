package httpcore

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunCacheHit(t *testing.T) {
	var chiamate int32
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&chiamate, 1)
		_, _ = w.Write([]byte("una volta"))
	})
	c := clientPer(pool, Options{Cache: NewRunCache(10, 1<<20)})
	for i := 0; i < 3; i++ {
		r, err := c.FetchPagina(context.Background(), srv.URL, 0)
		if err != nil {
			t.Fatalf("Fetch %d: %v", i, err)
		}
		if string(r.Body) != "una volta" {
			t.Fatalf("corpo = %q", r.Body)
		}
	}
	if got := atomic.LoadInt32(&chiamate); got != 1 {
		t.Fatalf("il server e' stato chiamato %d volte, atteso 1 (cache hit)", got)
	}
}

func TestChiaveCacheNormalizza(t *testing.T) {
	a := ChiaveCache("get", "HTTP://Esempio.COM/x")
	b := ChiaveCache("GET", "http://esempio.com/x")
	if a != b {
		t.Fatalf("chiavi diverse per URL equivalenti: %q vs %q", a, b)
	}
}

func TestRunCacheSfollaPerVoci(t *testing.T) {
	rc := NewRunCache(2, 0)
	mk := func() *Response { return &Response{Status: 200, Byte: 1} }
	rc.put("a", mk())
	rc.put("b", mk())
	_ = rc.get("a") // "a" diventa la piu' recente
	rc.put("c", mk())
	if rc.get("b") != nil {
		t.Fatalf("b (la meno recente) doveva essere sfollata")
	}
	if rc.get("a") == nil || rc.get("c") == nil {
		t.Fatalf("a e c dovevano restare")
	}
}

func TestHostLimiterSpaziaRichieste(t *testing.T) {
	l := NewHostLimiter(50*time.Millisecond, 1)
	ctx := context.Background()
	if err := l.Wait(ctx, "host"); err != nil {
		t.Fatalf("prima attesa: %v", err)
	}
	inizio := time.Now()
	if err := l.Wait(ctx, "host"); err != nil {
		t.Fatalf("seconda attesa: %v", err)
	}
	if trascorso := time.Since(inizio); trascorso < 40*time.Millisecond {
		t.Fatalf("la seconda richiesta doveva attendere ~50ms, attesa %v", trascorso)
	}
}

func TestHostLimiterRispettaContesto(t *testing.T) {
	l := NewHostLimiter(time.Hour, 1)
	_ = l.Wait(context.Background(), "host") // consuma il burst
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx, "host"); err == nil {
		t.Fatalf("Wait doveva tornare l'errore del contesto scaduto")
	}
}

func TestHostLimiterBurstNonAttende(t *testing.T) {
	l := NewHostLimiter(time.Hour, 3)
	inizio := time.Now()
	for i := 0; i < 3; i++ {
		if err := l.Wait(context.Background(), "host"); err != nil {
			t.Fatalf("burst %d: %v", i, err)
		}
	}
	if time.Since(inizio) > 100*time.Millisecond {
		t.Fatalf("il burst non doveva attendere")
	}
}
