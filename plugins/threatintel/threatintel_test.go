package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

const chiave = "chiave-segreta-abuse"

type fonteFinta struct {
	mu       sync.Mutex
	status   int
	chiamate []string
}

func (s *fonteFinta) registra(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.chiamate = append(s.chiamate, string(b))
	s.mu.Unlock()
	return string(b)
}

func urlhaus(s *fonteFinta) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corpo := s.registra(r)
		if r.Header.Get("Auth-Key") != chiave {
			w.WriteHeader(401)
			return
		}
		if s.status != 0 {
			w.WriteHeader(s.status)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/host/" {
			w.WriteHeader(404)
			return
		}
		switch corpo {
		case "host=evil.example":
			w.Write([]byte(`{"query_status":"ok","urlhaus_reference":"https://urlhaus.abuse.ch/host/evil.example/","host":"evil.example","url_count":"2",
"blacklists":{"spamhaus_dbl":"abused_legit_malware","surbl":"not listed"},
"urls":[{"url":"http://evil.example/a.exe","url_status":"online","threat":"malware_download","tags":["exe","AgentTesla"],"date_added":"2026-11-01 10:00:00 UTC"},
        {"url":"http://evil.example/b.sh","url_status":"offline","threat":"malware_download","tags":["mirai"],"date_added":"2026-10-01 10:00:00 UTC"}]}`))
		case "host=198.51.100.9":
			w.Write([]byte(`{"query_status":"ok","urls":[{"url":"http://198.51.100.9/x","url_status":"offline","threat":"malware_download"}]}`))
		default:
			w.Write([]byte(`{"query_status":"no_results"}`))
		}
	}
}

func threatfox(s *fonteFinta) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		corpo := s.registra(r)
		if r.Header.Get("Auth-Key") != chiave {
			w.WriteHeader(401)
			return
		}
		var q map[string]any
		json.Unmarshal([]byte(corpo), &q)
		if q["query"] != "search_ioc" {
			w.Write([]byte(`{"query_status":"unknown_query"}`))
			return
		}
		switch q["search_term"] {
		case "198.51.100.9":
			w.Write([]byte(`{"query_status":"ok","data":[
 {"id":"1","ioc":"198.51.100.9:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Cobalt Strike","confidence_level":100,"first_seen":"2026-10-01 00:00:00 UTC","last_seen":null,"tags":["c2"]},
 {"id":"2","ioc":"198.51.100.99:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Other","confidence_level":100}]}`))
		case "203.0.113.5":
			// Solo un IOC che non e' l'asset: la ricerca larga lo riporta.
			w.Write([]byte(`{"query_status":"ok","data":[{"ioc":"203.0.113.55:80","ioc_type":"ip:port","threat_type":"botnet_cc","confidence_level":100}]}`))
		default:
			w.Write([]byte(`{"query_status":"no_result","data":"Your search did not yield any results"}`))
		}
	}
}

func otx(s *fonteFinta) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.registra(r)
		if r.Header.Get("X-OTX-API-KEY") != "chiave-otx" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/indicators/IPv4/198.51.100.9/general" {
			w.Write([]byte(`{"pulse_info":{"count":3,"pulses":[{"name":"CS beacons","malware_families":[{"display_name":"Cobalt Strike"}]}]}}`))
			return
		}
		w.Write([]byte(`{"pulse_info":{"count":0,"pulses":[]}}`))
	}
}

type ambiente struct{ uh, tf, ox *fonteFinta }

func prepara(t *testing.T) ambiente {
	t.Helper()
	a := ambiente{&fonteFinta{}, &fonteFinta{}, &fonteFinta{}}
	for env, h := range map[string]http.HandlerFunc{EnvURLURLhaus: urlhaus(a.uh), EnvURLThreatFox: threatfox(a.tf), EnvURLOTX: otx(a.ox)} {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		t.Setenv(env, srv.URL)
	}
	t.Setenv(netguard.EnvBloccaPrivati, "")
	t.Setenv("TI_TEST_ABUSE", chiave)
	t.Setenv("TI_TEST_OTX", "chiave-otx")
	limiteAbuse = &enrich.Limitatore{Max: 1000, Finestra: time.Second}
	limiteOTX = &enrich.Limitatore{Max: 1000, Finestra: time.Second}
	return a
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return threatintel{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}

func decodifica(t *testing.T, v any) map[string]plugincontract.Finding {
	t.Helper()
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	json.Unmarshal(b, &fs)
	m := map[string]plugincontract.Finding{}
	for _, f := range fs {
		m[f.Asset+"|"+f.Key] = f
	}
	return m
}
