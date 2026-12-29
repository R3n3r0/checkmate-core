package main

import (
	"context"
	"encoding/json"
	"errors"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Il trasporto vero contro un server DNS locale: query, flag RD e risposta.
func TestTrasportoVero(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("UDP non disponibile:", err)
	}
	var rd sync.Map
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		rd.Store(q.Question[0].Name, q.RecursionDesired)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = append(m.Answer, rr("example.com NS ns1.example.com."))
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	time.Sleep(50 * time.Millisecond)
	r, err := (dnsRete{guardato: true, timeout: 2 * time.Second}).Chiedi(context.Background(), pc.LocalAddr().String(), "example.com", dns.TypeNS, false)
	if err != nil {
		t.Fatal(err)
	}
	if ns := recordNS(r.Answer, "example.com"); len(ns) != 1 || ns[0] != "ns1.example.com" || !r.Authoritative {
		t.Fatalf("risposta = %v", r)
	}
	if v, _ := rd.Load("example.com."); v != false {
		t.Errorf("RD = %v, atteso false", v)
	}
	// Un server che non risponde: errore di timeout.
	muto, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer muto.Close()
	_, err = (dnsRete{guardato: true, timeout: 200 * time.Millisecond}).Chiedi(context.Background(), muto.LocalAddr().String(), "example.com", dns.TypeA, true)
	if !errors.Is(err, errTimeoutDNS) {
		t.Errorf("errore = %v", err)
	}
}

func TestRegistrabile(t *testing.T) {
	casi := map[string]string{"ns1.example.co.uk": "example.co.uk", "ns-1.awsdns-01.com": "awsdns-01.com", "a.b.github.io": "github.io", "example.com": "example.com"}
	for in, atteso := range casi {
		if got := Registrabile(in); got != atteso {
			t.Errorf("%s = %s, atteso %s", in, got, atteso)
		}
	}
}

func TestConfigNonValide(t *testing.T) {
	installa(t, nil)
	casi := []map[string]any{
		{"checks": []string{"cname"}},
		{"checks": []string{"ns", "ns"}},
		{"cloud_providers": []string{"ovh"}},
		{"probe_ports": []int{0}},
		{"probe_ports": []int{1, 2, 3, 4, 5}},
		{"concurrency": 51},
		{"max_hosts": 1001},
		{"max_rdap": 201},
		{"timeout_ms": 600001},
		{"query_timeout_ms": 10001},
		{"resolver": "dns.google"},
		{"resolver": "169.254.169.254"},
		{"hosts": []string{"non valido!"}},
		{"sconosciuto": 1},
	}
	for _, c := range casi {
		if _, err := prova(c, map[string]any{"hosts": "example.com"}); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	if _, err := prova(nil, map[string]any{}); err == nil {
		t.Error("senza nomi: atteso errore")
	}
	if _, err := prova(nil, map[string]any{"hosts": []any{"10.0.0.1"}}); err == nil {
		t.Error("solo IP: atteso errore")
	}
}

func TestCtxAnnullato(t *testing.T) {
	installa(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"hosts": []string{"example.com"}})
	if _, err := (danglingdns{}).Execute(ctx, plugincontract.Input{Config: raw}); err == nil {
		t.Fatal("atteso errore con il contesto annullato")
	}
}

func TestManifest(t *testing.T) {
	m := danglingdns{}.Manifest()
	if m.Name != "dangling-dns" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, danglingdns{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(raw)
		return err
	})
}
