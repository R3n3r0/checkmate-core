package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// finto risponde da una tabella; i nomi assenti sono NXDOMAIN.
type finto struct {
	mu      sync.Mutex
	tabella map[string][]string
	errori  map[string]error
	query   []string
}

func (f *finto) LookupHost(ctx context.Context, host string) ([]string, error) {
	f.mu.Lock()
	f.query = append(f.query, host)
	f.mu.Unlock()
	if err, ok := f.errori[host]; ok {
		return nil, err
	}
	if a, ok := f.tabella[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func usa(t *testing.T, f *finto) {
	t.Helper()
	vecchio := nuovoRisolutore
	nuovoRisolutore = func(time.Duration) Risolutore { return f }
	t.Cleanup(func() { nuovoRisolutore = vecchio })
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := dnsbl{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodifica(t *testing.T, v any) []plugincontract.Finding {
	t.Helper()
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	json.Unmarshal(b, &fs)
	return fs
}

func TestNomeQuery(t *testing.T) {
	if got := NomeQuery(netip.MustParseAddr("192.0.2.1"), "zen.spamhaus.org"); got != "1.2.0.192.zen.spamhaus.org" {
		t.Fatal(got)
	}
	got := NomeQuery(netip.MustParseAddr("2001:db8:1:2::abcd"), "zen.spamhaus.org")
	atteso := "d.c.b.a.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.zen.spamhaus.org"
	if got != atteso {
		t.Fatalf("%s\n%s", got, atteso)
	}
}

func TestInterpreta(t *testing.T) {
	casi := []struct {
		zona  string
		ind   []string
		stato string
		sev   plugincontract.Severity
	}{
		{"zen.spamhaus.org", []string{"127.0.0.2"}, "listed", "high"},
		{"zen.spamhaus.org", []string{"127.0.0.10"}, "listed", "medium"},
		{"zen.spamhaus.org", []string{"127.0.0.11", "127.0.0.4"}, "listed", "high"},
		{"zen.spamhaus.org", []string{"127.255.255.254"}, "refused", ""},
		{"zen.spamhaus.org", []string{"127.255.255.255"}, "refused", ""},
		{"zen.spamhaus.org", []string{"127.255.255.252"}, "refused", ""},
		{"dbl.spamhaus.org", []string{"127.0.1.255"}, "refused", ""},
		{"dbl.spamhaus.org", []string{"127.0.1.5"}, "listed", "high"},
		{"dbl.spamhaus.org", []string{"127.0.1.2"}, "listed", "medium"},
		{"bl.spamcop.net", []string{"127.0.0.2"}, "listed", "medium"},
		{"bl.spamcop.net", []string{"127.255.255.1"}, "refused", ""},
		{"bl.spamcop.net", []string{"198.51.100.7"}, "error", ""},
		{"bl.spamcop.net", []string{"127.0.0.1"}, "error", ""},
	}
	for _, c := range casi {
		e := Interpreta(c.zona, c.ind)
		if e.Stato != c.stato || (c.sev != "" && e.Gravita != c.sev) {
			t.Errorf("%s %v: %+v", c.zona, c.ind, e)
		}
	}
}

func TestDNSBLErrori(t *testing.T) {
	usa(t, &finto{})
	for _, cfg := range []map[string]any{
		{"ip_lists": []string{"zen spamhaus"}}, {"concurrency": 100}, {"max_assets": 0.5}, {"query_timeout_ms": 20000}, {"x": 1},
	} {
		b, _ := json.Marshal(cfg)
		if _, err := (dnsbl{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"assets": "192.0.2.1"}}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
	if _, err := (dnsbl{}).Execute(context.Background(), plugincontract.Input{}); err == nil {
		t.Fatal("senza ingressi atteso errore")
	}
	b, _ := json.Marshal(map[string]any{"max_assets": 1})
	if _, err := (dnsbl{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"assets": "192.0.2.1,192.0.2.2"}}); err == nil {
		t.Fatal("oltre max_assets atteso errore")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, dnsbl{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
