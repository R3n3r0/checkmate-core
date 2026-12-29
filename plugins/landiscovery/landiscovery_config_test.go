package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestManifestCapability(t *testing.T) {
	m := lanDiscovery{}.Manifest()
	if len(m.Capabilities) != 1 || m.Capabilities[0] != "CAP_NET_BIND_SERVICE" {
		t.Fatalf("il plugin deve chiedere solo CAP_NET_BIND_SERVICE: %v", m.Capabilities)
	}
}

func TestBersagli(t *testing.T) {
	stub := func(_ context.Context, n string) (netip.Addr, error) {
		if n == "nas.corp.example" {
			return netip.MustParseAddr("10.0.0.9"), nil
		}
		return netip.Addr{}, errors.New("non trovato")
	}
	b, avvisi, err := risolviBersagli(context.Background(), []string{"10.0.0.0/30", "10.0.0.1", "169.254.169.254", "nas.corp.example", "assente.example"}, stub)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, x := range b {
		got = append(got, x.ip.String()+"="+x.asset)
	}
	if strings.Join(got, ",") != "10.0.0.1=10.0.0.1,10.0.0.2=10.0.0.2,10.0.0.9=nas.corp.example" {
		t.Errorf("bersagli: %v", got)
	}
	if len(avvisi) != 2 {
		t.Errorf("avvisi: %v", avvisi)
	}
	for _, cattivo := range []string{"10.0.0.0/21", "2001:db8::/64", "2001:db8::1", "-iL", "a b"} {
		if _, _, err := risolviBersagli(context.Background(), []string{cattivo}, stub); err == nil {
			t.Errorf("bersaglio %q accettato", cattivo)
		}
	}
	if b, _, err := risolviBersagli(context.Background(), []string{"10.0.0.0/22"}, stub); err != nil || len(b) != 1022 {
		t.Errorf("/22: %d %v", len(b), err)
	}
}

func TestBersagliDalNodoAMonte(t *testing.T) {
	o, _ := leggiConfig(json.RawMessage(`{}`))
	v, err := voci(o, map[string]any{"host": []any{
		map[string]any{"ip": "10.0.0.5", "type": "printer"}, "10.0.0.6", map[string]any{"host": "10.0.0.7"},
	}})
	if err != nil || strings.Join(v, ",") != "10.0.0.5,10.0.0.6,10.0.0.7" {
		t.Fatalf("voci: %v %v", v, err)
	}
	o, _ = leggiConfig(json.RawMessage(`{"host_path":"addr"}`))
	v, err = voci(o, map[string]any{"host": []any{map[string]any{"addr": "10.0.0.8"}, map[string]any{"x": 1}}})
	if err != nil || strings.Join(v, ",") != "10.0.0.8" {
		t.Fatalf("voci con host_path: %v %v", v, err)
	}
	if _, err := voci(o, map[string]any{}); err == nil {
		t.Error("senza bersagli serve un errore")
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []string{
		`{"probes":["arp"]}`, `{"probes":["nbns","nbns"]}`, `{"passive_protocols":["llmnr"]}`,
		`{"passive":true,"passive_protocols":["dhcp"]}`, `{"passive":true,"passive_seconds":1}`,
		`{"rate":5000}`, `{"retries":4}`, `{"timeout_ms":50}`, `{"interface":"eth0; rm"}`, `{"sconosciuto":1}`,
		`{"targets":[` + strings.Repeat(`"10.0.0.1",`, 64) + `"10.0.0.1"]}`,
	} {
		if _, err := leggiConfig(json.RawMessage(c)); err == nil {
			t.Errorf("config %s accettata", c)
		}
	}
}

func TestQueryPassive(t *testing.T) {
	nb := append([]byte{0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0}, codificaNetBIOS("WPAD", ' ', 0x00)...)
	if n, ok := queryNBNS(append(nb, 0x00, 0x20, 0x00, 0x01)); !ok || n[0] != "wpad<00>" {
		t.Fatalf("query NBT-NS: %v %v", n, ok)
	}
	// NBSTAT non e' una risoluzione di nome.
	if _, ok := queryNBNS(pacchettoNBNS(bersaglio{})); ok {
		t.Error("una query NBSTAT non e' una name query")
	}
	if _, ok := interpretaQuery("mdns", []byte{1, 2, 3}); ok {
		t.Error("datagramma rotto riconosciuto come query")
	}
	if p, v := prodottoServer("Linux/4.14 UPnP/1.0 MiniUPnPd/2.1"); p != "MiniUPnPd" || v != "2.1" {
		t.Errorf("prodotto: %q %q", p, v)
	}
	if _, ok := locationAmmessa("http://user:pw@127.0.0.1/x", netip.MustParseAddr("127.0.0.1")); ok {
		t.Error("LOCATION con credenziali accettata")
	}
	if _, ok := locationAmmessa("http://router.local/x", netip.MustParseAddr("127.0.0.1")); ok {
		t.Error("LOCATION con un nome accettata: si scarica solo dall'IP che ha risposto")
	}
}

func TestEsempi(t *testing.T) {
	manifestcheck.Esempi(t, lanDiscovery{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
