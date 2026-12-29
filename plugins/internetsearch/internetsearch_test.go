package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

const chiave = "shodan-chiave-segreta-0123456789"

// shodanFinto risponde come l'API di Shodan: total risultati per la query,
// 100 per pagina, IP di documentazione.
type shodanFinto struct {
	mu       sync.Mutex
	percorsi []string
	totale   int
	crediti  int
	errore   int // status della ricerca, se diverso da 0
}

func (s *shodanFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.percorsi = append(s.percorsi, r.URL.Path+"?page="+r.URL.Query().Get("page"))
	s.mu.Unlock()
	if r.URL.Query().Get("key") != chiave {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"Invalid API key"}`))
		return
	}
	switch r.URL.Path {
	case "/api-info":
		fmt.Fprintf(w, `{"query_credits":%d,"plan":"freelancer"}`, s.crediti)
	case "/shodan/host/count":
		fmt.Fprintf(w, `{"total":%d,"matches":[]}`, s.totale)
	case "/shodan/host/search":
		if s.errore != 0 {
			w.WriteHeader(s.errore)
			return
		}
		p, _ := strconv.Atoi(r.URL.Query().Get("page"))
		var m []string
		for i := (p - 1) * 100; i < p*100 && i < s.totale; i++ {
			m = append(m, fmt.Sprintf(`{"ip_str":"203.0.113.%d","port":443,"transport":"tcp","hostnames":["h%d.example.com","*.wild.example.com","non valido"],"org":"Example S.p.A.","product":"nginx","timestamp":"2026-11-20T10:00:00"}`, i%250, i))
		}
		if p == 1 {
			m = append(m, `{"ip_str":"10.0.0.5","port":22,"hostnames":[]}`)
		}
		fmt.Fprintf(w, `{"total":%d,"matches":[%s]}`, s.totale, strings.Join(m, ","))
	default:
		w.WriteHeader(404)
	}
}

func (s *shodanFinto) ricerche() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, p := range s.percorsi {
		if strings.HasPrefix(p, "/shodan/host/search") {
			n++
		}
	}
	return n
}

func prepara(t *testing.T, h http.Handler, env string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv(env, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	t.Setenv("SHODAN_TEST_KEY", chiave)
	enrich.PermettiDocumentazione = true
	for _, l := range limiti {
		l.Azzera()
	}
	// Il limitatore vero aspetterebbe un secondo per richiesta.
	for _, l := range limiti {
		l.Max = 1000
	}
}

func esegui(t *testing.T, cfg map[string]any) (plugincontract.Output, error) {
	t.Helper()
	raw, _ := json.Marshal(cfg)
	return ricerca{}.Execute(context.Background(), plugincontract.Input{Config: raw})
}
