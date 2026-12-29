package main

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func TestCorpoLimitato(t *testing.T) {
	// 200 KiB di assegnamenti: se ne leggono 64 KiB, e bastano.
	srv := avvia(t, &sito{risorse: map[string]risorsa{"/.env": {corpo: "A=1\n" + strings.Repeat("B=2\n", 50<<10)}}})
	out := esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.env"}}, nil)
	f := perChiave(t, out)["/.env"]
	if f == nil {
		t.Fatal("manca .env")
	}
	ev := f["evidence"].(map[string]any)
	if len(ev["keys"].([]any)) != 2 {
		t.Errorf("chiavi = %v", ev["keys"])
	}
}

func TestParallelismoEPausa(t *testing.T) {
	var attivi, massimo atomic.Int32
	srv := avvia(t, &sito{fallback: func(w http.ResponseWriter, r *http.Request) {
		n := attivi.Add(1)
		for {
			m := massimo.Load()
			if n <= m || massimo.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		attivi.Add(-1)
		http.NotFound(w, r)
	}})
	esegui(t, map[string]any{"url": srv.URL, "concurrency": 2}, nil)
	if massimo.Load() > 2 {
		t.Fatalf("richieste in parallelo: %d, massimo 2", massimo.Load())
	}
	inizio := time.Now()
	esegui(t, map[string]any{"url": srv.URL, "concurrency": 1, "delay_ms": 30, "checks": []string{"/.env", "/.git/HEAD", "/metrics"}}, nil)
	if time.Since(inizio) < 90*time.Millisecond {
		t.Errorf("delay_ms non rispettato: %v", time.Since(inizio))
	}
}

func TestURLDalDato(t *testing.T) {
	srv := avvia(t, &sito{risorse: esposto()})
	fs := perChiave(t, esegui(t, map[string]any{"url_path": "web.url", "checks": []string{"/.git/HEAD"}},
		map[string]any{"url": map[string]any{"web": map[string]any{"url": srv.URL}}}))
	if fs["/.git/HEAD"] == nil {
		t.Fatalf("finding = %v", fs)
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(&sito{risorse: esposto()})
	defer srv.Close()
	p := x509.NewCertPool()
	p.AddCert(srv.Certificate())
	originale := radiciTLS
	radiciTLS = p
	defer func() { radiciTLS = originale }()
	fs := perChiave(t, esegui(t, map[string]any{"url": srv.URL, "checks": []string{"/.env"}}, nil))
	if fs["/.env"] == nil || !strings.HasPrefix(fs["/.env"]["asset"].(string), "https://") {
		t.Fatalf("finding = %v", fs)
	}
}

func TestNetguard(t *testing.T) {
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	srv := avvia(t, &sito{})
	out := esegui(t, map[string]any{"url": srv.URL}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("bloccato da netguard: niente findings")
	}
	if e, _ := out.Data["result"].(map[string]any)["error"].(string); !strings.Contains(e, "netguard") {
		t.Fatalf("errore = %q", e)
	}
}
