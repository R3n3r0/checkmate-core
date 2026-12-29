package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestPortaChiusa(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	porta := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	out, err := esegui(t, cfg(porta, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data["result"].(map[string]any)
	fs, ok := findings(t, out)
	if res["port_closed"] == true && (!ok || len(fs) != 0) {
		t.Errorf("porta chiusa: attesa una lista vuota, avuto %v %v", fs, ok)
	}
	if res["port_closed"] != true && ok {
		t.Error("silenzio: findings non attesi")
	}
}

func TestMetadataBloccati(t *testing.T) {
	_, err := esegui(t, map[string]any{"host": "169.254.169.254"}, nil)
	if err == nil || !strings.Contains(err.Error(), "bloccata") {
		t.Fatalf("atteso il blocco netguard: %v", err)
	}
}

func TestHostDalDato(t *testing.T) {
	s := &serverFinto{client: true, stratum: 2}
	porta := avvia(t, s)
	out, err := esegui(t, map[string]any{"host_path": "h", "port": porta, "timeout_ms": 300, "retries": 0}, map[string]any{"host": map[string]any{"h": "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Data["result"].(map[string]any)["host"] != "127.0.0.1" {
		t.Error("host dal dato")
	}
}

func TestTimestamp(t *testing.T) {
	ora := time.Date(2030, 6, 1, 12, 0, 0, 123456789, time.UTC)
	if d := daNTP(aNTP(ora)).Sub(ora); d < -time.Microsecond || d > time.Microsecond {
		t.Errorf("andata e ritorno NTP: scarto %v", d)
	}
}

func TestVariabili(t *testing.T) {
	v, n := variabili([]byte(`version="a, b", system=Linux,, stratum=3, vuota, refid="x`))
	if n != 5 || v["version"] != "a, b" || v["system"] != "Linux" || v["stratum"] != "3" || v["refid"] != "x" {
		t.Errorf("variabili: %v %d", v, n)
	}
	lunghe := strings.Repeat("a=1,", 1000)
	if _, n := variabili([]byte(lunghe)); n != maxVariabili {
		t.Errorf("conteggio non limitato: %d", n)
	}
}

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"host": "-x"}, {"host": "a b"}, {"host": "x", "port": 70000}, {"host": "x", "timeout_ms": 5001},
		{"host": "x", "timeout_ms": -1}, {"host": "x", "retries": 3}, {"host": "x", "ignoto": true},
	}
	for i, c := range casi {
		if _, err := esegui(t, c, nil); err == nil {
			t.Errorf("caso %d %v: atteso errore", i, c)
		}
	}
	if _, err := esegui(t, map[string]any{}, nil); err == nil {
		t.Error("host mancante")
	}
}

func TestManifest(t *testing.T) {
	m := ntpcheck{}.Manifest()
	var schema map[string]any
	if m.Name != "ntp-check" || m.APIVersion != plugincontract.APIVersion || json.Unmarshal(m.ConfigSchema, &schema) != nil {
		t.Fatalf("manifest: %+v", m)
	}
	ok := false
	for _, p := range m.Outputs {
		ok = ok || (p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings)
	}
	if !ok {
		t.Error("porta findings mancante")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio da leggiConfig,
// la stessa validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, ntpcheck{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, _, err = leggiConfig(raw)
		return err
	})
}
