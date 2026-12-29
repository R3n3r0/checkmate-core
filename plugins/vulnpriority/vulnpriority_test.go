package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

const tokenFinto = "vc-segreto-123456"

// recordADP costruisce un record CVE JSON 5 con l'ADP della CISA.
func recordFinto(cve, es, auto, imp string) string {
	return `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"` + cve + `"},"containers":{"cna":{},"adp":[
	 {"providerMetadata":{"shortName":"CVE"}},
	 {"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"version":"2.0.3","timestamp":"2024-07-02T04:00:00Z",
	  "options":[{"Exploitation":"` + es + `"},{"Automatable":"` + auto + `"},{"Technical Impact":"` + imp + `"}]}}}]}]}}`
}

const kevFinto = `{"catalogVersion":"2026.11.20","vulnerabilities":[
 {"cveID":"CVE-2024-6387","dateAdded":"2024-07-10","knownRansomwareCampaignUse":"Unknown"},
 {"cveID":"CVE-2021-41773","dateAdded":"2021-11-03","knownRansomwareCampaignUse":"Known"}]}`

type server struct {
	richieste   atomic.Int32
	adp         map[string]string
	statusADP   atomic.Int32
	statusKEV   atomic.Int32
	zip         []byte
	sha         string
	auth        atomic.Value
	authZip     atomic.Value
	vcRichieste atomic.Int32
	url         string
	mu          sync.Mutex
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.richieste.Add(1)
	switch {
	case strings.HasPrefix(r.URL.Path, "/vr/"):
		if st := s.statusADP.Load(); st != 0 {
			w.WriteHeader(int(st))
			return
		}
		corpo, ok := s.adp[strings.TrimPrefix(r.URL.Path, "/vr")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(corpo))
	case r.URL.Path == "/kev":
		if st := s.statusKEV.Load(); st != 0 {
			w.WriteHeader(int(st))
			return
		}
		w.Write([]byte(kevFinto))
	case r.URL.Path == "/vc/v3/backup/vulncheck-kev":
		s.vcRichieste.Add(1)
		s.auth.Store(r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer "+tokenFinto {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{
			"filename": "vulncheck-kev.zip", "sha256": s.sha, "url": s.url + "/s3/vulncheck-kev.zip?X-Amz-Signature=firma-segreta",
		}}})
	case r.URL.Path == "/s3/vulncheck-kev.zip":
		s.authZip.Store(r.Header.Get("Authorization"))
		w.Write(s.zip)
	default:
		http.NotFound(w, r)
	}
}

func zipFinto(t *testing.T, contenuto string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	f, err := zw.Create("vulncheck_known_exploited_vulnerabilities.json")
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte(contenuto))
	zw.Close()
	return b.Bytes()
}

func prepara(t *testing.T) *server {
	t.Helper()
	s := &server{adp: map[string]string{
		"/2024/6xxx/CVE-2024-6387.json":   recordFinto("CVE-2024-6387", "poc", "no", "total"),
		"/2021/41xxx/CVE-2021-41773.json": recordFinto("CVE-2021-41773", "active", "yes", "total"),
		"/2023/0xxx/CVE-2023-0001.json":   recordFinto("CVE-2023-0001", "none", "no", "partial"),
		"/2022/1xxx/CVE-2022-1388.json":   recordFinto("CVE-2022-1388", "none", "yes", "total"),
	}}
	s.zip = zipFinto(t, `[{"cve":["CVE-2022-1388"],"knownRansomwareCampaignUse":"Known","date_added":"2022-05-10T00:00:00Z"}]`)
	somma := sha256.Sum256(s.zip)
	s.sha = hex.EncodeToString(somma[:])
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	t.Setenv(EnvURLVulnrichment, srv.URL+"/vr")
	t.Setenv(EnvURLKEV, srv.URL+"/kev")
	t.Setenv(EnvURLVulnCheck, srv.URL+"/vc")
	t.Setenv(netguard.EnvBloccaPrivati, "")
	muADP.Lock()
	cacheADP = map[string]recordADP{}
	muADP.Unlock()
	muCataloghi.Lock()
	cataloghi = map[string]*catalogoKEV{}
	muCataloghi.Unlock()
	adesso = time.Now
	t.Cleanup(func() { adesso = time.Now })
	return s
}

var ingresso = []plugincontract.Finding{
	{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "OpenSSH: CVE-2024-6387", Port: 22, Protocol: "tcp"},
	{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Severity: "info", Title: "22/tcp aperta"},
	{Asset: "web.prod.example.com", Kind: "package-vuln", Key: "Debian/apache2/CVE-2021-41773", Severity: "medium", Title: "apache2"},
	{Asset: "web.prod.example.com", Kind: "cve", Key: "CVE-2023-0001", Severity: "low", Title: "x"},
	{Asset: "10.0.0.9", Kind: "cve", Key: "CVE-2019-9999", Severity: "medium", Title: "senza ADP"},
	{Asset: "10.0.0.9", Kind: "ssvc", Key: "CVE-2024-6387", Severity: "high", Title: "derivato altrui"},
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any, meta map[string]plugincontract.AssetMeta) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := vulnpriority{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati, AssetMeta: meta})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func finding(t *testing.T, v any) []plugincontract.Finding {
	t.Helper()
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	if err := json.Unmarshal(b, &fs); err != nil {
		t.Fatal(err)
	}
	return fs
}

func perChiave(fs []plugincontract.Finding) map[string]plugincontract.Finding {
	m := map[string]plugincontract.Finding{}
	for _, f := range fs {
		m[f.Asset+"|"+f.Key] = f
	}
	return m
}
