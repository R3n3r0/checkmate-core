package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// bundleDebian e' un estratto del JSON del tracker, nella sua forma.
const bundleDebian = `{
 "openssh": {
  "CVE-2024-6387": {"scope":"remote","releases":{
    "bookworm":{"status":"resolved","fixed_version":"1:9.2p1-2+deb12u3","urgency":"not yet assigned","repositories":{"bookworm":"1:9.2p1-2+deb12u3"}},
    "bullseye":{"status":"resolved","fixed_version":"0","urgency":"not yet assigned"},
    "sid":{"status":"resolved","fixed_version":"1:9.7p1-7"}}},
  "CVE-2023-51385": {"releases":{"bookworm":{"status":"open","urgency":"unimportant"}}},
  "CVE-2099-0001": {"releases":{"bookworm":{"status":"resolved","fixed_version":"1:9.2p1-2+deb12u9"}}}
 },
 "linux": {"CVE-2024-1086": {"releases":{"bookworm":{"status":"resolved","fixed_version":"6.1.76-1"}}}},
 "apache2": {"CVE-2021-41773": {"releases":{"bookworm":{"status":"resolved","fixed_version":"0"}}}}
}`

const osvUbuntu = `{"id":"UBUNTU-CVE-2024-6387","upstream":["CVE-2024-6387"],"affected":[
 {"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:8.9p1-3ubuntu0.10"}]}]},
 {"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]},
 {"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`

const vexRedHatFinto = `{
 "document":{"tracking":{"id":"CVE-2024-6387"}},
 "product_tree":{
  "branches":[{"branches":[{"branches":[
    {"product":{"product_id":"AppStream-9.4.0.Z.MAIN","product_identification_helper":{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}}},
    {"product":{"product_id":"BaseOS-9.2.0.Z.EUS","product_identification_helper":{"cpe":"cpe:/o:redhat:rhel_eus:9.2::baseos"}}},
    {"product":{"product_id":"red_hat_enterprise_linux_7","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux:7"}}},
    {"product":{"product_id":"openshift-4","product_identification_helper":{"cpe":"cpe:/a:redhat:openshift:4"}}}]}]}],
  "relationships":[
   {"category":"default_component_of","full_product_name":{"product_id":"AppStream-9.4.0.Z.MAIN:openssh-0:8.7p1-38.el9_4.1.src"},"product_reference":"openssh-0:8.7p1-38.el9_4.1.src","relates_to_product_reference":"AppStream-9.4.0.Z.MAIN"},
   {"category":"default_component_of","full_product_name":{"product_id":"BaseOS-9.2.0.Z.EUS:openssh-0:8.7p1-30.el9_2.4.x86_64"},"product_reference":"openssh-0:8.7p1-30.el9_2.4.x86_64","relates_to_product_reference":"BaseOS-9.2.0.Z.EUS"},
   {"category":"default_component_of","full_product_name":{"product_id":"red_hat_enterprise_linux_7:openssh"},"product_reference":"openssh","relates_to_product_reference":"red_hat_enterprise_linux_7"},
   {"category":"default_component_of","full_product_name":{"product_id":"openshift-4:rhcos"},"product_reference":"rhcos","relates_to_product_reference":"openshift-4"}]},
 "vulnerabilities":[{"cve":"CVE-2024-6387","product_status":{
   "fixed":["AppStream-9.4.0.Z.MAIN:openssh-0:8.7p1-38.el9_4.1.src","BaseOS-9.2.0.Z.EUS:openssh-0:8.7p1-30.el9_2.4.x86_64"],
   "known_not_affected":["red_hat_enterprise_linux_7:openssh"],
   "known_affected":["openshift-4:rhcos"]}}]}`

type server struct {
	richieste atomic.Int32
	debian    atomic.Int32
	status    atomic.Int32
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.richieste.Add(1)
	if st := s.status.Load(); st != 0 {
		w.WriteHeader(int(st))
		return
	}
	switch {
	case r.URL.Path == "/debian/json":
		s.debian.Add(1)
		w.Write([]byte(bundleDebian))
	case r.URL.Path == "/osv/UBUNTU-CVE-2024-6387":
		w.Write([]byte(osvUbuntu))
	case r.URL.Path == "/vex/2024/cve-2024-6387.json":
		w.Write([]byte(vexRedHatFinto))
	default:
		http.NotFound(w, r)
	}
}

func prepara(t *testing.T) *server {
	t.Helper()
	s := &server{}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLDebian, srv.URL+"/debian/json")
	t.Setenv(EnvURLUbuntu, srv.URL+"/osv")
	t.Setenv(EnvURLRedHat, srv.URL+"/vex")
	t.Setenv(netguard.EnvBloccaPrivati, "")
	azzeraCache()
	adesso = func() time.Time { return time.Now().UTC() }
	t.Cleanup(func() { adesso = func() time.Time { return time.Now().UTC() } })
	return s
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any, stato json.RawMessage) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := fpLikelihood{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati, State: stato})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func righe(t *testing.T, v any) []map[string]any {
	t.Helper()
	b, _ := json.Marshal(v)
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func perKey(rs []map[string]any) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, r := range rs {
		m[r["asset"].(string)+"|"+r["key"].(string)] = r
	}
	return m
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

// --- fine helper; i test sono nei file fratelli fplikelihood_*_test.go ---
