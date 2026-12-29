package cloudranges

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Fixture ridotte ma con la stessa forma delle fonti vere.
var fixture = map[string]string{
	"/aws.json": `{"syncToken":"1","createDate":"2026-11-26-10-00-00","prefixes":[
		{"ip_prefix":"3.5.0.0/16","region":"eu-south-1","service":"AMAZON"},
		{"ip_prefix":"3.5.1.0/24","region":"eu-south-1","service":"S3"},
		{"ip_prefix":"0.0.0.0/0","region":"GLOBAL","service":"AMAZON"},
		{"ip_prefix":"non-un-prefisso","region":"x","service":"EC2"}],
		"ipv6_prefixes":[{"ipv6_prefix":"2600:1f14::/35","region":"eu-west-1","service":"EC2"}]}`,
	"/gcp.json": `{"creationTime":"2026-11-26T06:00:00","prefixes":[{"ipv4Prefix":"34.1.208.0/20","service":"Google Cloud","scope":"africa-south1"}]}`,
	"/azure.html": `<html><a href="https://example.invalid/x/ServiceTags_Public_20261123.json">no</a>
		<a href="BASE/download/ServiceTags_Public_20261123.json">Download</a></html>`,
	"/download/ServiceTags_Public_20261123.json": `{"changeNumber":428,"cloud":"Public","values":[
		{"name":"AzureCloud.westeurope","properties":{"region":"westeurope","systemService":"","addressPrefixes":["20.50.0.0/18"]}},
		{"name":"AppService.WestEurope","properties":{"region":"westeurope","systemService":"AzureAppService","addressPrefixes":["20.50.2.0/24","2603:1020::/47"]}}]}`,
	"/cloudflare-v4.txt": "173.245.48.0/20\n# commento\n\n104.16.0.0/13\n",
	"/cloudflare-v6.txt": "2606:4700::/32\n",
	"/fastly.json":       `{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e42::/31"]}`,
	"/oracle.json":       `{"last_updated_timestamp":"2026-10-28T02:47:53","regions":[{"region":"eu-milan-1","cidrs":[{"cidr":"152.67.128.0/19","tags":["OCI"]}]}]}`,
}

type fonteTest struct {
	srv    *httptest.Server
	mu     sync.Mutex
	visite map[string]int
	guasti map[string]bool
}

func nuovaFonte(t *testing.T) *fonteTest {
	t.Helper()
	f := &fonteTest{visite: map[string]int{}, guasti: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.visite[r.URL.Path]++
		guasto := f.guasti[r.URL.Path]
		f.mu.Unlock()
		corpo, ok := fixture[r.URL.Path]
		if !ok || guasto {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(strings.ReplaceAll(corpo, "BASE", "http://"+r.Host)))
	}))
	t.Cleanup(f.srv.Close)
	t.Setenv(EnvBaseURL, f.srv.URL)
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	Azzera()
	t.Cleanup(Azzera)
	return f
}

func (f *fonteTest) quante(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.visite[p]
}

func fontePer(idx *Indice, p string) Fonte {
	for _, f := range idx.Fonti() {
		if f.Provider == p {
			return f
		}
	}
	return Fonte{}
}
