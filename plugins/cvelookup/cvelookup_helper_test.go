package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// nvdFinto risponde come NVD e registra le richieste.
type nvdFinto struct {
	mu        sync.Mutex
	richieste []*http.Request
	status    int
	risposte  map[string]string // valore del parametro -> corpo
}

func (n *nvdFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	n.richieste = append(n.richieste, r)
	n.mu.Unlock()
	if n.status != 0 {
		w.WriteHeader(n.status)
		return
	}
	q := r.URL.Query()
	chiave := q.Get("cpeName")
	if chiave == "" {
		chiave = q.Get("virtualMatchString")
	}
	corpo, ok := n.risposte[chiave]
	if !ok {
		corpo = `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(corpo))
}

const rispostaOpenSSH = `{"resultsPerPage":2,"startIndex":0,"totalResults":2,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-6387","published":"2024-07-01T13:15:01.683","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"es","value":"Una condicion"},{"lang":"en","value":"A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd)."}],
  "metrics":{"cvssMetricV31":[
    {"source":"cna@x","type":"Secondary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":8.1,"baseSeverity":"HIGH"}},
    {"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
  "weaknesses":[{"description":[{"lang":"en","value":"CWE-364"}]}],
  "references":[{"url":"https://www.openssh.com/txt/release-9.8"},{"url":"javascript:alert(1)"},{"url":"https://www.openssh.com/txt/release-9.8"}]}},
 {"cve":{"id":"CVE-2008-3844","descriptions":[{"lang":"en","value":"Old one"}],
  "metrics":{"cvssMetricV2":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N/AC:L/Au:N/C:C/I:C/A:C","baseScore":9.3},"baseSeverity":"HIGH"}]}}}
]}`

const rispostaApache = `{"resultsPerPage":1,"startIndex":0,"totalResults":40,"vulnerabilities":[
 {"cve":{"id":"CVE-2021-41773","descriptions":[{"lang":"en","value":"` + "path traversal" + `"}],"metrics":{}}}
]}`

func prepara(t *testing.T, n *nvdFinto) {
	t.Helper()
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLNVD, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	vecchia := finestraNVD
	finestraNVD = 50 * time.Millisecond
	limiteNVD = &limitatore{}
	t.Cleanup(func() { finestraNVD = vecchia; limiteNVD = &limitatore{} })
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return cvelookup{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}

// risultatoNmap ha la forma di Output.Data["result"] di nmap-scan.
var risultatoNmap = map[string]any{
	"host": "10.0.0.5",
	"services": []map[string]any{
		{"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "8.2p1 Ubuntu 4ubuntu0.5",
			"cpe": []string{"cpe:/a:openbsd:openssh:8.2p1", "cpe:/o:linux:linux_kernel"}},
		{"port": 80, "protocol": "tcp", "service": "http", "product": "Apache httpd", "version": "2.4.41", "cpe": []string{}},
		{"port": 8080, "protocol": "tcp", "service": "http-proxy", "product": "", "version": "", "cpe": []string{}},
	},
}
