package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// --- piano e configurazione ---

func TestPiano(t *testing.T) {
	cfg, _ := leggiConfig(json.RawMessage(`{"exclude_paths":["/logout"],"disable_rules":[10096],"spider_minutes":1}`))
	imp, err := Valida(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Bersaglio("https://www.example.com/shop")
	senza := comeJSON(t, Piano(imp, b, nil, "/tmp/r"))
	con := comeJSON(t, Piano(imp, b, &specRidotta{File: "/tmp/openapi.json"}, "/tmp/r"))
	s := string(senza)
	for _, atteso := range []string{
		`"type":"passiveScan-config"`, `"type":"spider"`, `"type":"passiveScan-wait"`, `"type":"report"`,
		`"processForm":false`, `"postForm":false`, `"scanOnlyInScope":true`,
		`"^https://www\\.example\\.com(:443)?(/.*)?$"`, `"^https://www\\.example\\.com(:443)?/logout.*"`,
		`{"id":10096,"threshold":"off"}`, `"template":"traditional-json"`, `"maxDuration":1`,
	} {
		if !strings.Contains(s, atteso) {
			t.Errorf("piano senza %s:\n%s", atteso, s)
		}
	}
	for _, vietato := range []string{"activeScan", "spiderAjax", "openapi", "requestor", "script"} {
		if strings.Contains(s, vietato) {
			t.Errorf("piano con %s", vietato)
		}
	}
	if !strings.Contains(string(con), `"apiFile":"/tmp/openapi.json"`) || strings.Contains(string(con), "apiUrl") {
		t.Errorf("job openapi: %s", con)
	}
}

// comeJSON passa il piano da YAML, come lo legge ZAP, e lo riscrive in JSON
// per confrontarlo.
func comeJSON(t *testing.T, p piano) []byte {
	t.Helper()
	y, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := yaml.Unmarshal(y, &v); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	return b
}

func TestSegretiFuoriDaArgv(t *testing.T) {
	px, err := leggiProxy(proxyProva)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := leggiConfig(nil)
	imp, _ := Valida(cfg)
	b, _ := Bersaglio("https://www.example.com")
	vecchia := dirZAP
	dirZAP = "/opt/zap"
	defer func() { dirZAP = vecchia }()
	r, err := preparaEsecuzione(t.TempDir(), imp, b, nil, px, 1024)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(r.args, " ")
	if strings.Contains(argv, px.password) || strings.Contains(argv, "api.key") {
		t.Fatalf("segreti in argv: %s", argv)
	}
	for _, atteso := range []string{"-cmd", "-silent", "-notel", "-autorun", "-Xmx1024m", "-jar /opt/zap/zap.jar", "-configfile"} {
		if !strings.Contains(argv, atteso) {
			t.Errorf("argv senza %s: %s", atteso, argv)
		}
	}
	conf, _ := os.ReadFile(filepath.Join(r.lavoro, "zap.properties"))
	for _, atteso := range []string{"network.connection.httpProxy.enabled=true", "network.connection.httpProxy.port=41234", "network.connection.httpProxy.password=" + px.password, "start.checkAddonUpdates=false"} {
		if !strings.Contains(string(conf), atteso) {
			t.Errorf("configurazione senza %s", atteso)
		}
	}
	if info, _ := os.Stat(filepath.Join(r.lavoro, "zap.properties")); info.Mode().Perm() != 0o600 {
		t.Errorf("permessi della configurazione: %v", info.Mode())
	}
	for _, e := range r.env {
		if strings.Contains(e, px.password) {
			t.Errorf("segreto nell'ambiente: %s", e)
		}
	}
}

func TestProxyObbligatorio(t *testing.T) {
	if _, err := leggiProxy(""); err == nil {
		t.Fatal("senza proxy deve fallire")
	}
	if _, err := leggiProxy("http://checkmate:x@10.0.0.1:3128"); err == nil {
		t.Fatal("un proxy fuori da loopback non e' il proxy netguard")
	}
}

func TestLimiti(t *testing.T) {
	prima := limitiProcesso
	defer func() { limitiProcesso = prima }()
	limitiProcesso = func() (uint64, uint64) { return 512 << 20, 600 }
	if _, err := verificaLimiti(1024); err == nil || !strings.Contains(err.Error(), "PLUGIN_MEMORY_MB") {
		t.Errorf("512 MiB accettati: %v", err)
	}
	limitiProcesso = func() (uint64, uint64) { return 2048 << 20, 60 }
	if _, err := verificaLimiti(1024); err == nil || !strings.Contains(err.Error(), "PLUGIN_CPU_SECONDS") {
		t.Errorf("60 s di CPU accettati: %v", err)
	}
	limitiProcesso = func() (uint64, uint64) { return 2048 << 20, 600 }
	if h, err := verificaLimiti(1536); err != nil || h != 1024 {
		t.Errorf("heap %d, err %v: atteso meta' del limite", h, err)
	}
	limitiProcesso = func() (uint64, uint64) { return 0, 0 }
	if h, err := verificaLimiti(768); err != nil || h != 768 {
		t.Errorf("senza limiti: heap %d, err %v", h, err)
	}
}
