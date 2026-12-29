package main

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// --- trasporto reale contro un server DNS locale ---

func TestTrasportoReale(t *testing.T) {
	gestore := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		r.Authoritative = true
		soa := &dns.SOA{Hdr: hdr(zonaTest, dns.TypeSOA), Ns: "ns1.example.com.", Mbox: "h.example.com.", Serial: 7}
		switch q.Question[0].Qtype {
		case dns.TypeAXFR:
			// La zona in tre messaggi: SOA + 2 record, 3 record, SOA.
			r.Answer = []dns.RR{soa, &dns.A{Hdr: hdr("www.example.com.", dns.TypeA), A: net.ParseIP("192.0.2.1")}, &dns.A{Hdr: hdr("vpn.example.com.", dns.TypeA), A: net.ParseIP("192.0.2.2")}}
			_ = w.WriteMsg(r)
			r2 := r.Copy()
			r2.Answer = []dns.RR{&dns.A{Hdr: hdr("a.example.com.", dns.TypeA), A: net.ParseIP("192.0.2.3")}, &dns.A{Hdr: hdr("b.example.com.", dns.TypeA), A: net.ParseIP("192.0.2.4")}, &dns.A{Hdr: hdr("c.example.com.", dns.TypeA), A: net.ParseIP("192.0.2.5")}}
			_ = w.WriteMsg(r2)
			r3 := r.Copy()
			r3.Answer = []dns.RR{soa}
			_ = w.WriteMsg(r3)
			return
		case dns.TypeTXT:
			// Risposta grande: in UDP arriva troncata e va ripetuta in TCP.
			for i := 0; i < 40; i++ {
				r.Answer = append(r.Answer, &dns.TXT{Hdr: hdr(zonaTest, dns.TypeTXT), Txt: []string{strings.Repeat("x", 200)}})
			}
			if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
				r.Answer, r.Truncated = nil, true
			}
		default:
			r.Answer = []dns.RR{soa}
		}
		_ = w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("UDP locale non disponibile:", err)
	}
	porta := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(porta)))
	if err != nil {
		pc.Close()
		t.Skip("porta TCP gemella occupata:", err)
	}
	su, st := &dns.Server{PacketConn: pc, Handler: gestore}, &dns.Server{Listener: ln, Handler: gestore}
	go func() { _ = su.ActivateAndServe() }()
	go func() { _ = st.ActivateAndServe() }()
	defer su.Shutdown()
	defer st.Shutdown()
	server := net.JoinHostPort("127.0.0.1", strconv.Itoa(porta))
	tr := trasportoRete{guardato: true, timeout: 2 * time.Second}
	ctx := context.Background()

	q := new(dns.Msg)
	q.SetQuestion(zonaTest, dns.TypeSOA)
	r, err := tr.Interroga(ctx, q, server)
	if err != nil || !r.Authoritative || len(r.Answer) != 1 {
		t.Fatalf("SOA: %v %v", r, err)
	}
	q.SetQuestion(zonaTest, dns.TypeTXT)
	if r, err = tr.Interroga(ctx, q, server); err != nil || len(r.Answer) != 40 {
		t.Fatalf("TXT via TCP: %v", err)
	}

	es, err := tr.Trasferisci(ctx, zonaTest, server, 1000)
	if err != nil || !es.Ammesso || es.Record != 5 || es.Troncato || len(es.Campioni) != maxCampioni {
		t.Fatalf("AXFR: %+v %v", es, err)
	}
	es, err = tr.Trasferisci(ctx, zonaTest, server, 3)
	if err != nil || !es.Ammesso || es.Record != 3 || !es.Troncato {
		t.Fatalf("AXFR con tetto: %+v %v", es, err)
	}
}

func TestTrasportoNetguard(t *testing.T) {
	tr := trasportoRete{guardato: true, timeout: time.Second}
	q := new(dns.Msg)
	q.SetQuestion(zonaTest, dns.TypeSOA)
	if _, err := tr.Interroga(context.Background(), q, "169.254.169.254:53"); err == nil || !strings.Contains(err.Error(), "netguard") {
		t.Fatalf("metadata non bloccato: %v", err)
	}
	if _, err := tr.Trasferisci(context.Background(), zonaTest, "169.254.169.254:53", 10); err == nil {
		t.Fatal("AXFR verso metadata non bloccato")
	}
}
