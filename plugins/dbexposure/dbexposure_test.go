package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- helper --------------------------------------------------------------

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	b, _ := json.Marshal(out)
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func prova(cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	var raw json.RawMessage
	if cfg != nil {
		raw, _ = json.Marshal(cfg)
	}
	return dbexposure{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindDB || f["asset"] != "127.0.0.1" || f["protocol"] != "tcp" {
			t.Errorf("finding = %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m
}

// --- test ----------------------------------------------------------------

func TestManifest(t *testing.T) {
	m := dbexposure{}.Manifest()
	if m.Name != "db-exposure" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
	ok := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			ok = true
		}
	}
	if !ok || m.UI.Type != "table" {
		t.Fatal("manca la porta findings o la UI table")
	}
}

func TestTuttiEsposti(t *testing.T) {
	redis := &redisFinto{}
	mongo := &mongoFinto{}
	kube := httptest.NewTLSServer(kubeletFinto(false))
	defer kube.Close()
	porte := map[string]any{
		"redis":         avviaTCP(t, redis.gestisci),
		"memcached":     avviaTCP(t, memcachedFinto("")),
		"mongodb":       avviaTCP(t, mongo.gestisci),
		"elasticsearch": avviaHTTP(t, elasticFinto(false)),
		"couchdb":       avviaHTTP(t, couchFinto(false)),
		"etcd":          avviaHTTP(t, etcdFinto(false)),
		"docker":        avviaHTTP(t, dockerFinto),
		"kubelet":       portaDi(t, kube.URL),
	}
	out := esegui(t, map[string]any{"host": "127.0.0.1", "ports": porte}, nil)
	fs := perChiave(t, out)
	attese := map[string]string{
		"redis": "critical", "memcached": "high", "mongodb": "critical", "elasticsearch": "high",
		"couchdb": "critical", "etcd": "critical", "docker": "critical", "kubelet": "critical",
	}
	versioni := map[string]string{
		"redis": "7.2.4", "memcached": "1.6.21", "mongodb": "7.0.5", "elasticsearch": "8.11.1",
		"couchdb": "3.3.2", "etcd": "3.5.9", "docker": "24.0.7",
	}
	for s, sev := range attese {
		k := s + "/" + strconv.Itoa(porte[s].(int))
		f := fs[k]
		if f == nil {
			t.Errorf("manca %s: %v", k, out.Data["result"])
			continue
		}
		if f["severity"] != sev {
			t.Errorf("%s: gravita' %v, attesa %s", k, f["severity"], sev)
		}
		ev := f["evidence"].(map[string]any)
		if v := versioni[s]; v != "" && ev["version"] != v {
			t.Errorf("%s: versione %v, attesa %s", k, ev["version"], v)
		}
		if f["port"] != float64(porte[s].(int)) {
			t.Errorf("%s: porta %v", k, f["port"])
		}
	}
	mk := "mongodb/" + strconv.Itoa(porte["mongodb"].(int))
	if db := fs[mk]["evidence"].(map[string]any)["databases"].([]any); len(db) != 2 {
		t.Errorf("database mongo = %v", db)
	}
	kk := "kubelet/" + strconv.Itoa(porte["kubelet"].(int))
	if n := fs[kk]["evidence"].(map[string]any)["pods_total"]; n != float64(2) {
		t.Errorf("pod = %v", n)
	}
	// Solo comandi di lettura.
	for _, c := range redis.comandi {
		if c != "PING" && c != "INFO server" {
			t.Errorf("comando redis inatteso: %q", c)
		}
	}
	for _, c := range mongo.comandi {
		if c != "hello" && c != "buildInfo" && c != "listDatabases" {
			t.Errorf("comando mongo inatteso: %q", c)
		}
	}
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true || len(res["services"].([]any)) != 8 {
		t.Errorf("result = %v", res)
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) != 8 {
		t.Fatalf("render = %s", out.Render)
	}
}

func TestAutenticazioneRichiesta(t *testing.T) {
	kube := httptest.NewTLSServer(kubeletFinto(true))
	defer kube.Close()
	porte := map[string]any{
		"redis":         avviaTCP(t, (&redisFinto{risposta: "-NOAUTH Authentication required."}).gestisci),
		"memcached":     avviaTCP(t, memcachedFinto("CLIENT_ERROR unauthenticated")),
		"mongodb":       avviaTCP(t, (&mongoFinto{auth: true}).gestisci),
		"elasticsearch": avviaHTTP(t, elasticFinto(true)),
		"couchdb":       avviaHTTP(t, couchFinto(true)),
		"etcd":          avviaHTTP(t, etcdFinto(true)),
		"kubelet":       portaDi(t, kube.URL),
	}
	servizi := []string{}
	for s := range porte {
		servizi = append(servizi, s)
	}
	out := esegui(t, map[string]any{"host": "127.0.0.1", "ports": porte, "services": servizi}, nil)
	fs := perChiave(t, out)
	if len(fs) != len(porte) {
		t.Fatalf("finding: %d, attesi %d: %v", len(fs), len(porte), out.Data["result"])
	}
	for k, f := range fs {
		if f["severity"] != "info" || f["evidence"].(map[string]any)["status"] != statoAuth {
			t.Errorf("%s = %v", k, f)
		}
	}
}
