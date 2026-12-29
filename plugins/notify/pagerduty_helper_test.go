package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/consegna"
)

func init() {
	consegna.AttesaBase = time.Millisecond
	consegna.AttesaMassima = 5 * time.Millisecond
	consegna.RetryAfterMassimo = 10 * time.Millisecond
}

const chiavePD = "R0123456789abcdefABCDEF0123456789"

type eventoRicevuto struct {
	RoutingKey  string `json:"routing_key"`
	EventAction string `json:"event_action"`
	DedupKey    string `json:"dedup_key"`
	Client      string `json:"client"`
	Payload     struct {
		Summary   string         `json:"summary"`
		Source    string         `json:"source"`
		Severity  string         `json:"severity"`
		Component string         `json:"component"`
		Class     string         `json:"class"`
		Details   map[string]any `json:"custom_details"`
	} `json:"payload"`
	Links []struct {
		Href string `json:"href"`
	} `json:"links"`
}

// pagerDutyFinto imita /v2/enqueue: 202 per gli eventi validi, e prima
// rifiuta con 429 le prime limita richieste.
type pagerDutyFinto struct {
	mu       sync.Mutex
	eventi   []eventoRicevuto
	limita   int
	chiamate int
}

func (p *pagerDutyFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.chiamate++
	if r.URL.Path != "/v2/enqueue" || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if p.limita > 0 {
		p.limita--
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var ev eventoRicevuto
	if err := json.Unmarshal(b, &ev); err != nil || ev.RoutingKey != chiavePD {
		w.WriteHeader(http.StatusBadRequest)
		// PagerDuty a volte riporta ciò che ha ricevuto: il plugin deve
		// oscurarlo.
		w.Write([]byte(`{"status":"invalid event","message":"Event object is invalid","errors":["routing_key ` + ev.RoutingKey + ` sconosciuta"]}`))
		return
	}
	p.eventi = append(p.eventi, ev)
	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte(`{"status":"success","message":"Event processed","dedup_key":"` + ev.DedupKey + `"}`))
}

func nuovoPD(t *testing.T) (*pagerDutyFinto, string) {
	t.Helper()
	p := &pagerDutyFinto{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	// La url della config deve essere di pagerduty.com: la si valida, poi
	// la chiamata va al server finto.
	endpointProvaPD = srv.URL + "/v2/enqueue"
	t.Cleanup(func() { endpointProvaPD = "" })
	return p, "https://events.eu.pagerduty.com/v2/enqueue"
}

func cfgPD(url string, extra string) string {
	return `{"channel":"pagerduty","routing_key_env":"PD_KEY","url":"` + url + `"` + extra + `}`
}
