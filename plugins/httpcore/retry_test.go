package httpcore

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetrySuTransitorioPoiSuccesso(t *testing.T) {
	var n int32
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	c := clientPer(pool, Options{Retry: RetryPolicy{Max: 2, Backoff: time.Millisecond}})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != 200 || string(r.Body) != "ok" {
		t.Fatalf("il ritentativo doveva avere successo, status=%d body=%q", r.Status, r.Body)
	}
	if got := atomic.LoadInt32(&n); got != 2 {
		t.Fatalf("il server e' stato chiamato %d volte, atteso 2", got)
	}
}

func TestRetryClassificazione(t *testing.T) {
	if transitorio(&Response{Status: 404}, nil, false) {
		t.Fatalf("un 404 non e' transitorio")
	}
	if !transitorio(&Response{Status: 500}, nil, false) {
		t.Fatalf("un 500 e' transitorio")
	}
	if !transitorio(&Response{Rallenta: true}, ErrRallenta, true) {
		t.Fatalf("ErrRallenta e' transitorio")
	}
}
