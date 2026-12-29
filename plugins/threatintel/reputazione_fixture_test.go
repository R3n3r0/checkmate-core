package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// --- AbuseIPDB e VirusTotal ---

type reputazioneFinta struct {
	mu       sync.Mutex
	percorsi []string
	status   int
}

func (s *reputazioneFinta) registra(r *http.Request) {
	s.mu.Lock()
	s.percorsi = append(s.percorsi, r.URL.RequestURI())
	s.mu.Unlock()
}

func abuseipdbFinto(s *reputazioneFinta) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.registra(r)
		if r.Header.Get("Key") != "chiave-abuseipdb" {
			w.WriteHeader(401)
			return
		}
		if s.status != 0 {
			w.WriteHeader(s.status)
			return
		}
		if r.URL.Path != "/check" || r.URL.Query().Get("verbose") != "" {
			w.WriteHeader(404)
			return
		}
		switch r.URL.Query().Get("ipAddress") {
		case "198.51.100.9":
			w.Write([]byte(`{"data":{"ipAddress":"198.51.100.9","isPublic":true,"isWhitelisted":false,"abuseConfidenceScore":92,"countryCode":"NL","usageType":"Data Center/Web Hosting/Transit","isp":"Hosting Example","domain":"hosting.example","isTor":false,"totalReports":41,"numDistinctUsers":17,"lastReportedAt":"2026-11-20T10:00:00+00:00"}}`))
		case "203.0.113.5":
			w.Write([]byte(`{"data":{"ipAddress":"203.0.113.5","isWhitelisted":false,"abuseConfidenceScore":30,"totalReports":2,"numDistinctUsers":2}}`))
		case "203.0.113.8":
			// In whitelist: pulito anche con segnalazioni.
			w.Write([]byte(`{"data":{"ipAddress":"203.0.113.8","isWhitelisted":true,"abuseConfidenceScore":40,"totalReports":5,"numDistinctUsers":3}}`))
		default:
			w.Write([]byte(`{"data":{"abuseConfidenceScore":0,"totalReports":0,"numDistinctUsers":0}}`))
		}
	}
}

func virustotalFinto(s *reputazioneFinta) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.registra(r)
		if r.Header.Get("x-apikey") != "chiave-vt" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/domains/evil.example":
			w.Write([]byte(`{"data":{"id":"evil.example","type":"domain","attributes":{"reputation":-40,"last_analysis_date":1795000000,
"last_analysis_stats":{"malicious":7,"suspicious":1,"harmless":60,"undetected":20,"timeout":0},
"last_analysis_results":{"EngineA":{"category":"malicious","result":"malware"},"EngineB":{"category":"malicious","result":"phishing"},"EngineC":{"category":"harmless","result":"clean"}}}}}`))
		case "/ip_addresses/198.51.100.9":
			w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":1,"suspicious":0,"harmless":70,"undetected":10}}}}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"code":"NotFoundError","message":"not found"}}`))
		}
	}
}

func preparaReputazione(t *testing.T) (*reputazioneFinta, *reputazioneFinta) {
	t.Helper()
	prepara(t)
	ab, vt := &reputazioneFinta{}, &reputazioneFinta{}
	for env, h := range map[string]http.HandlerFunc{EnvURLAbuseIPDB: abuseipdbFinto(ab), EnvURLVT: virustotalFinto(vt)} {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		t.Setenv(env, srv.URL)
	}
	t.Setenv("TI_TEST_ABUSEIPDB", "chiave-abuseipdb")
	t.Setenv("TI_TEST_VT", "chiave-vt")
	limiteAbuseIPDB = &enrich.Limitatore{Max: 1000, Finestra: time.Second}
	limiteVT = &enrich.Limitatore{Max: 1000, Finestra: time.Second}
	return ab, vt
}
