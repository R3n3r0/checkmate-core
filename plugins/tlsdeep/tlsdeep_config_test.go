package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestBersaglio(t *testing.T) {
	casi := []struct {
		in    string
		host  string
		porta int
	}{
		{"example.com", "example.com", 0},
		{"Example.COM.", "example.com", 0},
		{"example.com:8443", "example.com", 8443},
		{"https://user:pw@example.com:9443/x?t=1", "example.com", 9443},
		{"[2001:db8::1]:443", "2001:db8::1", 443},
	}
	for _, c := range casi {
		h, p, err := Bersaglio(c.in)
		if err != nil || h != c.host || p != c.porta {
			t.Errorf("%s: %s %d %v", c.in, h, p, err)
		}
	}
	for _, c := range []string{"http://example.com", "exa mple.com", "example.com:0", "https://user:segreto@/x"} {
		if _, _, err := Bersaglio(c); err == nil {
			t.Errorf("%s accettato", c)
		} else if strings.Contains(err.Error(), "segreto") {
			t.Errorf("credenziale nell'errore: %v", err)
		}
	}
}

func TestConfigRifiutata(t *testing.T) {
	for _, c := range []string{
		`{"host":"a.example.com","x":1}`,
		`{"host":"a.example.com","ports":[0]}`,
		`{"host":"a.example.com","ports":[1,2,3,4,5,6,7,8,9,10,11]}`,
		`{"host":"a.example.com","versions":["sslv2"]}`,
		`{"host":"a.example.com","starttls":{"25":"smtpx"}}`,
		`{"host":"a.example.com","starttls":{"porta":"smtp"}}`,
		`{"host":"a.example.com","max_handshakes":5}`,
		`{"host":"a.example.com","max_addresses":100}`,
		`{"host":"a.example.com","delay_ms":5000}`,
		`{"host":"a.example.com","timeout_ms":99999999}`,
		`{"host":"a.example.com","sni":"a b"}`,
		`{"host":"a.example.com","sslbl_key_env":"X"}`,
		`{"host":"a.example.com","sslbl":true,"sslbl_key_env":"sk-123 456"}`,
		`{}`,
	} {
		if _, err := (tlsdeep{}).Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(c)}); err == nil {
			t.Errorf("config accettata: %s", c)
		}
	}
}

func TestAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (tlsdeep{}).Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"host":"127.0.0.1"}`)}); err == nil {
		t.Error("esecuzione annullata senza errore")
	}
}

func TestHostDalDato(t *testing.T) {
	risolviOrig := risolvi
	defer func() { risolvi = risolviOrig }()
	chiesto := ""
	risolvi = func(_ context.Context, nome string) ([]netip.Addr, error) {
		chiesto = nome
		return nil, nil
	}
	out, err := tlsdeep{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host_path":"name"}`), Data: map[string]any{"host": map[string]any{"name": "www.example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if chiesto != "www.example.com" || out.Data["result"].(map[string]any)["error"] == nil {
		t.Errorf("host %q, risultato %v", chiesto, out.Data["result"])
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings senza indirizzi")
	}
}

func TestEsempiDelManifest(t *testing.T) {
	manifestcheck.Esempi(t, tlsdeep{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		_, err = valida(cfg, false)
		return err
	})
}
