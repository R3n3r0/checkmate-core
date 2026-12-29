package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// --- client DNS -----------------------------------------------------------

// serverDNS e' un resolver finto su UDP (e TCP sulla stessa porta, per le
// risposte troncate).
type serverDNS struct {
	risposte func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource)
	tronca   map[string]bool
}

func (s *serverDNS) costruisci(t *testing.T, req []byte, udp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(req)
	if err != nil {
		t.Errorf("query non valida: %v", err)
		return nil
	}
	q, err := p.Question()
	if err != nil {
		t.Errorf("domanda non valida: %v", err)
		return nil
	}
	nome := strings.TrimSuffix(q.Name.String(), ".")
	risp := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
	if udp && s.tronca[nome] {
		risp.Header.Truncated = true
	} else {
		rc, ans := s.risposte(q)
		risp.Header.RCode = rc
		risp.Answers = ans
	}
	b, err := risp.Pack()
	if err != nil {
		t.Errorf("pack: %v", err)
	}
	return b
}

func (s *serverDNS) avvia(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("UDP non disponibile: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, da, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if b := s.costruisci(t, buf[:n], true); b != nil {
				_, _ = pc.WriteTo(b, da)
			}
		}
	}()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err == nil {
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					b := s.costruisci(t, req, false)
					binary.BigEndian.PutUint16(l[:], uint16(len(b)))
					_, _ = c.Write(append(l[:], b...))
				}()
			}
		}()
	}
	return pc.LocalAddr().String()
}

func cname(da, a string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(da + "."), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(a + ".")},
	}
}

func recordA(nome, ip string) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(nome + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
	}
}

func TestClientDNS(t *testing.T) {
	s := &serverDNS{tronca: map[string]bool{"t.example.com": true}}
	s.risposte = func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource) {
		nome := strings.TrimSuffix(q.Name.String(), ".")
		switch nome {
		case "a.example.com":
			// Catena verso un nome che non esiste: NXDOMAIN con il CNAME.
			return dnsmessage.RCodeNameError, []dnsmessage.Resource{cname("a.example.com", "vecchia.azurewebsites.net")}
		case "c.example.com":
			if q.Type != dnsmessage.TypeA {
				return dnsmessage.RCodeSuccess, nil
			}
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{cname("c.example.com", "org.github.io"), recordA("org.github.io", "192.0.2.10")}
		case "p.example.com":
			// Resolver che non segue la catena: serve una seconda query.
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{cname("p.example.com", "q.example.net")}
		case "q.example.net":
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{recordA("q.example.net", "192.0.2.11")}
		case "t.example.com":
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{cname("t.example.com", "x.cloudapp.net")}
		case "x.cloudapp.net":
			return dnsmessage.RCodeNameError, nil
		case "loop.example.com":
			return dnsmessage.RCodeSuccess, []dnsmessage.Resource{cname("loop.example.com", "loop2.example.com"), cname("loop2.example.com", "loop.example.com")}
		case "fail.example.com":
			return dnsmessage.RCodeServerFailure, nil
		}
		return dnsmessage.RCodeNameError, nil
	}
	addr := s.avvia(t)
	r := nuovoRisolutore(addr, 2*time.Second)
	ctx := context.Background()

	got, err := r.Risolvi(ctx, "a.example.com")
	if err != nil || !got.NXDomain || fmt.Sprint(got.Catena) != "[vecchia.azurewebsites.net]" {
		t.Errorf("a: %+v %v", got, err)
	}
	got, err = r.Risolvi(ctx, "c.example.com")
	if err != nil || got.NXDomain || fmt.Sprint(got.Indirizzi) != "[192.0.2.10]" || fmt.Sprint(got.Catena) != "[org.github.io]" {
		t.Errorf("c: %+v %v", got, err)
	}
	got, err = r.Risolvi(ctx, "p.example.com")
	if err != nil || fmt.Sprint(got.Indirizzi) != "[192.0.2.11]" || fmt.Sprint(got.Catena) != "[q.example.net]" {
		t.Errorf("p: %+v %v", got, err)
	}
	got, err = r.Risolvi(ctx, "nessuno.example.com")
	if err != nil || !got.NXDomain || len(got.Catena) != 0 {
		t.Errorf("nessuno: %+v %v", got, err)
	}
	if _, err := r.Risolvi(ctx, "loop.example.com"); err == nil || !strings.Contains(err.Error(), "circolare") {
		t.Errorf("loop: %v", err)
	}
	if _, err := r.Risolvi(ctx, "fail.example.com"); err == nil || !strings.Contains(err.Error(), "ServerFailure") {
		t.Errorf("fail: %v", err)
	}
	got, err = r.Risolvi(ctx, "t.example.com")
	if err != nil {
		t.Logf("troncata: %v (TCP forse non disponibile)", err)
	} else if !got.NXDomain || fmt.Sprint(got.Catena) != "[x.cloudapp.net]" {
		t.Errorf("t: %+v", got)
	}
}

func TestClientDNSSenzaRisposta(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	r := nuovoRisolutore(pc.LocalAddr().String(), 200*time.Millisecond)
	inizio := time.Now()
	_, err = r.Risolvi(context.Background(), "a.example.com")
	if err == nil || !strings.Contains(err.Error(), "in tempo") {
		t.Fatalf("errore = %v", err)
	}
	if time.Since(inizio) > 2*time.Second {
		t.Fatalf("timeout non rispettato")
	}
}
