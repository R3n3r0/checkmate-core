package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// osvFinto risponde a querybatch e /v1/vulns/{id}.
type osvFinto struct {
	mu       sync.Mutex
	batch    []map[string]any
	dettagli []string
	vulns    map[string]map[string]string // ecosistema/nome@versione -> id
	corpi    map[string]string
}

func (o *osvFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		var req struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string } `json:"package"`
				Version string                           `json:"version"`
			} `json:"queries"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		var m map[string]any
		json.Unmarshal(b, &m)
		o.batch = append(o.batch, m)
		var res []any
		for _, q := range req.Queries {
			k := q.Package.Ecosystem + "/" + q.Package.Name + "@" + q.Version
			ids := o.vulns[k]
			var vs []any
			for id := range ids {
				vs = append(vs, map[string]any{"id": id, "modified": "2024-01-01T00:00:00Z"})
			}
			if len(vs) == 0 {
				res = append(res, map[string]any{})
			} else {
				res = append(res, map[string]any{"vulns": vs})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		o.dettagli = append(o.dettagli, id)
		c, ok := o.corpi[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(c))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

const ghsa = `{"id":"GHSA-xxxx-yyyy-zzzz","summary":"Prototype pollution in lodash","details":"Versions before 4.17.21 are vulnerable.",
 "aliases":["CVE-2021-23337"],"modified":"2024-02-01T00:00:00Z",
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
 "database_specific":{"severity":"HIGH"},
 "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
 "references":[{"type":"WEB","url":"https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"},{"type":"WEB","url":"ftp://no"}]}`

const debian = `{"id":"DSA-5000-1","summary":"openssl security update","details":"",
 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
 "affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}]}`

func prepara(t *testing.T, o *osvFinto) {
	t.Helper()
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLOSV, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	return osvlookup{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	m := map[string]map[string]any{}
	for _, f := range out.Data[plugincontract.FindingsPort].([]any) {
		fm := f.(map[string]any)
		if fm["kind"] != "package-vuln" {
			t.Errorf("kind: %v", fm["kind"])
		}
		m[fm["key"].(string)] = fm
	}
	return m
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
