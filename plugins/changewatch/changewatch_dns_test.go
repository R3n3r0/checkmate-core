package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// serverDNS avvia un resolver finto su 127.0.0.1 che risponde con i record
// di zona, in ordine e TTL diversi a ogni richiesta.
func serverDNS(t *testing.T, zona *atomic.Value) string {
	t.Helper()
	var giro atomic.Int32
	gestore := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		r.RecursionAvailable = true
		g := giro.Add(1)
		domanda := q.Question[0]
		righe := zona.Load().(map[string][]string)[dns.TypeToString[domanda.Qtype]]
		if domanda.Name == "servfail.example.com." {
			r.Rcode = dns.RcodeServerFailure
		}
		for i := range righe {
			// Ordine ruotato e TTL che scende: non sono un cambio.
			testo := righe[(i+int(g))%len(righe)]
			rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", domanda.Name, 300-g, dns.TypeToString[domanda.Qtype], testo))
			if err != nil {
				t.Errorf("record %q: %v", testo, err)
				continue
			}
			r.Answer = append(r.Answer, rr)
		}
		_ = w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("UDP locale non disponibile:", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: gestore}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestDNS(t *testing.T) {
	zona := &atomic.Value{}
	zona.Store(map[string][]string{
		"A":  {"192.0.2.1", "192.0.2.2", "192.0.2.3"},
		"MX": {"10 MX1.example.com.", "20 mx2.example.com."},
	})
	resolver := serverDNS(t, zona)
	w := watch{Tipo: "dns", Bersaglio: "Example.com.", Record: []string{"mx", "A"}}
	leggi := func() map[string]any {
		return findings(t, esegui(t, config{Watches: []watch{w}, Resolver: resolver}, nil))[0]
	}
	a, b := leggi(), leggi()
	if a["key"] != "dns/example.com/A,MX" || a["asset"] != "example.com" {
		t.Fatalf("finding: %v", a)
	}
	ia := a["evidence"].(map[string]any)["fingerprint"]
	if ia != b["evidence"].(map[string]any)["fingerprint"] {
		t.Fatal("ordine e TTL diversi non devono cambiare l'impronta")
	}
	if rec := a["evidence"].(map[string]any)["records"].([]string); len(rec) != 5 || rec[3] != "MX 10 mx1.example.com." {
		t.Fatalf("record: %v", rec)
	}

	zona.Store(map[string][]string{
		"A":  {"192.0.2.1", "192.0.2.2", "198.51.100.66"},
		"MX": {"10 mx1.example.com.", "20 mx2.example.com."},
	})
	w.Attese = []string{ia.(string)}
	out := esegui(t, config{Watches: []watch{w}, Resolver: resolver}, nil)
	if c, ok := out.Data["changed"].(map[string]any); !ok || c["count"] != 1 {
		t.Fatalf("un A cambiato deve emettere changed: %v", out.Data)
	}
}

func TestDNSErroreSenzaFinding(t *testing.T) {
	zona := &atomic.Value{}
	zona.Store(map[string][]string{"A": {"192.0.2.1"}})
	resolver := serverDNS(t, zona)
	out := esegui(t, config{Watches: []watch{
		{Tipo: "dns", Bersaglio: "example.com", Record: []string{"A"}, Attese: []string{strings.Repeat("1", 64)}},
		{Tipo: "dns", Bersaglio: "servfail.example.com", Record: []string{"A"}},
	}, Resolver: resolver}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con un oggetto non osservato findings non deve essere emesso")
	}
	if _, ok := out.Data["ok"]; ok {
		t.Fatal("con un oggetto non osservato ok non deve essere emesso")
	}
	if _, ok := out.Data["changed"]; !ok {
		t.Fatal("il cambio dell'altro oggetto e' certo: changed va emesso")
	}
	res := out.Data["result"].(map[string]any)
	if res["complete"] != false || len(res["errors"].([]string)) != 1 {
		t.Fatalf("result: %v", res)
	}
}

func TestImprontaDNS(t *testing.T) {
	a := ImprontaDNS([]string{"A"}, []string{"A 192.0.2.2", "A 192.0.2.1", "A 192.0.2.1"})
	b := ImprontaDNS([]string{"A"}, []string{"A 192.0.2.1", "A 192.0.2.2"})
	if a != b {
		t.Fatal("ordine e doppioni non contano")
	}
	if ImprontaDNS([]string{"A", "MX"}, nil) == ImprontaDNS([]string{"A"}, nil) {
		t.Fatal("i tipi sorvegliati fanno parte dell'impronta")
	}
}
