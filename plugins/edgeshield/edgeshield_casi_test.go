package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestRiconoscimento(t *testing.T) {
	if daCNAME("e123.a.AKAMAIEDGE.net.") != "akamai" || daCNAME("d111.cloudfront.net") != "cloudfront" || daCNAME("evilcloudfront.net") != "" {
		t.Error("CNAME")
	}
	h := http.Header{}
	h.Set("X-Amz-Cf-Id", "abc")
	h.Set("Server", "nginx")
	if got := daHeader(h); len(got) != 1 || got["cloudfront"] != "x-amz-cf-id" {
		t.Errorf("header: %v", got)
	}
	if a, b := normalizza([]byte(pagina("X", nonce()))), normalizza([]byte(pagina("X", nonce()+"ff"))); a != b {
		t.Error("la normalizzazione non toglie i nonce")
	}
}

func TestImperva(t *testing.T) {
	var chiamate int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chiamate++
		r.ParseForm()
		if r.Method != http.MethodPost || r.Form.Get("resp_format") != "json" {
			w.WriteHeader(400)
			return
		}
		io.WriteString(w, `{"ipRanges":["45.60.0.0/16","0.0.0.0/0"],"ipv6Ranges":["2a02:e980::/29"],"res":0}`)
	}))
	defer srv.Close()
	t.Setenv(envImperva, srv.URL)
	muImperva.Lock()
	cacheImperva = nil
	muImperva.Unlock()
	l, avviso := intervalliImperva(context.Background(), false)
	if avviso != "" || len(l) != 2 {
		t.Fatalf("imperva: %v %q", l, avviso)
	}
	// Seconda volta dalla cache.
	intervalliImperva(context.Background(), false)
	if chiamate != 1 {
		t.Errorf("chiamate: %d", chiamate)
	}
	// API giu': snapshot.
	srv.Close()
	muImperva.Lock()
	cacheImperva = nil
	muImperva.Unlock()
	l, avviso = intervalliImperva(context.Background(), false)
	if avviso == "" || len(l) != len(snapshotImperva) {
		t.Errorf("ripiego: %d %q", len(l), avviso)
	}
	iv := &intervalli{imperva: l}
	if iv.Edge(netip.MustParseAddr("45.60.1.1")) != "imperva" {
		t.Error("IP Imperva non riconosciuto")
	}
}

func TestConfigRifiutata(t *testing.T) {
	for _, c := range []string{
		`{"hosts":["a.example.com"],"x":1}`,
		`{"hosts":["a.example.com"],"scheme":"ftp"}`,
		`{"hosts":["a.example.com"],"port":70000}`,
		`{"hosts":["a.example.com"],"origins":["non-ip"]}`,
		`{"hosts":["10.0.0.1"]}`,
		`{"hosts":["a.example.com"],"max_probes":99999}`,
		`{"hosts":["a.example.com"],"concurrency":100}`,
		`{"hosts":["a.example.com"],"timeout_ms":99999999}`,
		`{}`,
	} {
		if _, err := (edgeshield{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config accettata: %s", c)
		}
	}
}

func TestAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (edgeshield{}).Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"hosts":["a.example.com"]}`)}); err == nil {
		t.Error("esecuzione annullata senza errore")
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, edgeshield{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		_, err = valida(cfg)
		return err
	})
}
