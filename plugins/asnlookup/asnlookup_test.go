package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/manifestcheck"
	"go-va-continous-scanner/plugins/netguard"
)

// ripe finge la RIPEstat Data API per due reti.
type ripe struct {
	mu       sync.Mutex
	chiamate []string
	fallisci string // call che risponde 500
}

var reti = map[string]struct{ asn, prefix, rir, geo string }{
	"193.0.6.139": {"3333", "193.0.0.0/21", "NL", "NL"},
	"203.0.113.7": {"64500", "203.0.113.0/24", "CN", "RU"},
}

func (s *ripe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parti := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	call := parti[0]
	res := r.URL.Query().Get("resource")
	s.mu.Lock()
	s.chiamate = append(s.chiamate, call+" "+res)
	s.mu.Unlock()
	if r.URL.Query().Get("sourceapp") == "" {
		w.WriteHeader(400)
		return
	}
	if call == s.fallisci {
		w.WriteHeader(500)
		return
	}
	n := reti[res]
	var data string
	switch call {
	case "network-info":
		data = fmt.Sprintf(`{"asns":[%q],"prefix":%q}`, n.asn, n.prefix)
	case "as-overview":
		data = fmt.Sprintf(`{"resource":%q,"holder":"HOLDER-%s","announced":true}`, strings.TrimPrefix(res, "AS"), res)
	case "rir-stats-country":
		data = fmt.Sprintf(`{"located_resources":[{"resource":"x","location":%q}]}`, n.rir)
	case "maxmind-geo-lite":
		data = fmt.Sprintf(`{"located_resources":[{"resource":"x","locations":[{"country":%q,"city":"","covered_percentage":100}]}]}`, n.geo)
	}
	fmt.Fprintf(w, `{"status":"ok","data_call_name":%q,"data":%s}`, call, data)
}

type risolutore map[string][]string

func (r risolutore) LookupHost(ctx context.Context, h string) ([]string, error) {
	if a, ok := r[h]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func prepara(t *testing.T, s *ripe, r risolutore) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLRIPEstat, srv.URL)
	t.Setenv(netguard.EnvBloccaPrivati, "")
	limite = &enrich.Limitatore{Max: 1000, Finestra: time.Second}
	muHolder.Lock()
	holder = map[int64]voceHolder{}
	muHolder.Unlock()
	vecchio := nuovoRisolutore
	nuovoRisolutore = func(time.Duration) enrich.Risolutore { return r }
	t.Cleanup(func() { nuovoRisolutore = vecchio })
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := asnlookup{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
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

func TestASNTabellaSenzaRegola(t *testing.T) {
	s := &ripe{}
	prepara(t, s, risolutore{"www.ripe.net": {"193.0.6.139", "10.0.0.1"}})
	monte := []plugincontract.Finding{{Asset: "203.0.113.7", Kind: "open-port", Key: "tcp/443", Title: "x"}}
	out := esegui(t, nil, map[string]any{"assets": "www.ripe.net", "findings": plugincontract.FindingsData(monte)})
	righe := out.Data["result"].([]map[string]any)
	per := map[string]map[string]any{}
	for _, r := range righe {
		per[fmt.Sprint(r["ip"])] = r
	}
	if r := per["193.0.6.139"]; r["asset"] != "www.ripe.net" || r["asn"] != "AS3333" || r["holder"] != "HOLDER-AS3333" || r["prefix"] != "193.0.0.0/21" || r["country"] != "NL" {
		t.Fatalf("riga: %v", r)
	}
	if per["10.0.0.1"]["status"] != "not-public" {
		t.Fatal("un IP privato non va mandato a RIPEstat")
	}
	if per["203.0.113.7"]["country"] != "CN" {
		t.Fatal("asset dai finding")
	}
	fs := decodifica(t, out.Data["findings"])
	if len(fs) != 1 || fs[0].Key != "tcp/443" {
		t.Fatalf("senza regola solo il passaggio: %+v", fs)
	}
	if _, ok := out.Data["matched"]; ok {
		t.Fatal("senza regola nessun finding proprio")
	}
	for _, c := range s.chiamate {
		if strings.Contains(c, "10.0.0.1") {
			t.Fatal("query per un IP privato")
		}
	}
}

func TestASNRegola(t *testing.T) {
	prepara(t, &ripe{}, nil)
	out := esegui(t, map[string]any{"allowed_countries": []string{"nl", "IT"}}, map[string]any{"assets": []any{"193.0.6.139", "203.0.113.7"}})
	fs := decodifica(t, out.Data["findings"])
	if len(fs) != 1 || fs[0].Asset != "203.0.113.7" || fs[0].Kind != "exposure" || fs[0].Key != "geo/asn" || fs[0].Severity != "medium" {
		t.Fatalf("%+v", fs)
	}
	if !strings.Contains(fs[0].Detail, "paese CN") {
		t.Fatal(fs[0].Detail)
	}
	// Con la geolocalizzazione il paese e' RU.
	out = esegui(t, map[string]any{"allowed_countries": []string{"NL"}, "country_source": "geo"}, map[string]any{"assets": "203.0.113.7"})
	if fs := decodifica(t, out.Data["findings"]); len(fs) != 1 || !strings.Contains(fs[0].Detail, "paese RU") {
		t.Fatalf("geo: %+v", fs)
	}
	// Regola sugli ASN.
	out = esegui(t, map[string]any{"allowed_asns": []int{3333}, "severity": "high"}, map[string]any{"assets": []any{"193.0.6.139", "203.0.113.7"}})
	fs = decodifica(t, out.Data["findings"])
	if len(fs) != 1 || fs[0].Asset != "203.0.113.7" || fs[0].Severity != "high" || !strings.Contains(fs[0].Detail, "AS64500") {
		t.Fatalf("asn: %+v", fs)
	}
}

func TestASNFonteGiu(t *testing.T) {
	prepara(t, &ripe{fallisci: "as-overview"}, nil)
	monte := []plugincontract.Finding{{Asset: "203.0.113.7", Kind: "open-port", Key: "tcp/443", Title: "x"}}
	out := esegui(t, map[string]any{"allowed_countries": []string{"NL"}}, map[string]any{"findings": plugincontract.FindingsData(monte)})
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("RIPEstat giu': niente findings")
	}
	if len(decodifica(t, out.Data["unchecked"])) != 1 {
		t.Fatal("unchecked atteso")
	}
}

func TestASNErrori(t *testing.T) {
	prepara(t, &ripe{}, nil)
	for _, cfg := range []map[string]any{
		{"allowed_countries": []string{"Italia"}}, {"allowed_asns": []int{0}}, {"country_source": "x"},
		{"max_assets": 501}, {"severity": "boh"}, {"timeout_ms": -1}, {"allowed": 1},
	} {
		b, _ := json.Marshal(cfg)
		if _, err := (asnlookup{}).Execute(context.Background(), plugincontract.Input{Config: b, Data: map[string]any{"assets": "193.0.6.139"}}); err == nil {
			t.Errorf("%v: atteso errore", cfg)
		}
	}
	if _, err := (asnlookup{}).Execute(context.Background(), plugincontract.Input{}); err == nil {
		t.Fatal("senza ingressi atteso errore")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, asnlookup{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
