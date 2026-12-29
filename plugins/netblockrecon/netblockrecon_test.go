package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/enrich"
)

// ripeFinto risponde alle chiamate RIPEstat da una tabella call -> risorsa
// -> data.
type ripeFinto struct {
	mu        sync.Mutex
	dati      map[string]map[string]string
	errori    map[string]int
	richieste []string
}

func (f *ripeFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/data.json")
	ris := r.URL.Query().Get("resource")
	f.richieste = append(f.richieste, call+"?"+r.URL.RawQuery)
	if s := f.errori[call]; s != 0 {
		w.WriteHeader(s)
		return
	}
	d, ok := f.dati[call][ris]
	if !ok {
		d = `{}`
	}
	fmt.Fprintf(w, `{"status":"ok","data":%s}`, d)
}

// dnsFinto risponde ai PTR da una tabella IP -> nomi; errori e servfail per
// IP.
type dnsFinto struct {
	ptr      map[string][]string
	errori   map[string]bool
	servfail map[string]bool
}

func (f dnsFinto) Chiedi(_ context.Context, _, nome string, _ uint16) (*dns.Msg, error) {
	ip := daReverse(nome)
	if f.errori[ip] {
		return nil, errors.New("il resolver non ha risposto in tempo")
	}
	if f.servfail[ip] {
		return &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: dns.RcodeServerFailure}}, nil
	}
	nomi, ok := f.ptr[ip]
	if !ok {
		return &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: dns.RcodeNameError}}, nil
	}
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: dns.RcodeSuccess}}
	for _, n := range nomi {
		m.Answer = append(m.Answer, &dns.PTR{Hdr: dns.RR_Header{Name: nome, Rrtype: dns.TypePTR, Class: dns.ClassINET}, Ptr: dns.Fqdn(n)})
	}
	return m, nil
}

// daReverse converte 1.113.0.203.in-addr.arpa. in 203.0.113.1 (solo IPv4).
func daReverse(n string) string {
	p := strings.Split(strings.TrimSuffix(strings.TrimSuffix(n, "."), ".in-addr.arpa"), ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

type etichetteFinte struct{}

func (etichetteFinte) Cerca(ip netip.Addr) []cloudranges.Etichetta {
	if netip.MustParsePrefix("198.51.100.0/24").Contains(ip) {
		return []cloudranges.Etichetta{{Provider: "aws", Servizio: "EC2", Regione: "eu-south-1", Prefisso: "198.51.100.0/24"}}
	}
	return nil
}

type ambiente struct {
	ripe     *ripeFinto
	rdap     int
	tls      map[string][]string
	handsake int
}

func prepara(t *testing.T, ripe *ripeFinto, f dnsFinto, tlsNomi map[string][]string) *ambiente {
	t.Helper()
	amb := &ambiente{ripe: ripe, tls: tlsNomi}
	srv := httptest.NewServer(ripe)
	t.Cleanup(srv.Close)
	t.Setenv(EnvURLRIPEstat, srv.URL)
	var mu sync.Mutex
	var rd *httptest.Server
	rd = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/boot/ipv4.json":
			fmt.Fprintf(w, `{"services":[[["198.0.0.0/8","203.0.0.0/8"],["%s/rdap/"]]]}`, rd.URL)
		case "/boot/ipv6.json":
			fmt.Fprintf(w, `{"services":[]}`)
		default:
			mu.Lock()
			amb.rdap++
			mu.Unlock()
			if !strings.HasPrefix(r.URL.Path, "/rdap/ip/") {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, `{"objectClassName":"ip network","handle":"NET-203-0-113-0-1","name":"EXAMPLE-NET","country":"it","startAddress":"203.0.113.0","endAddress":"203.0.113.255",
"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example S.p.A.\n"]]]}]}`)
		}
	}))
	t.Cleanup(rd.Close)
	t.Setenv(EnvURLBootstrap, rd.URL+"/boot")
	vDNS, vCloud, vTLS, vRIPE, vRDAP, vVer := nuovoInterrogatore, caricaCloud, stretta, limiteRIPE, limiteRDAP, verificaIP
	nuovoInterrogatore = func(bool, time.Duration) interrogatore { return f }
	caricaCloud = func(context.Context, bool, []string) (etichettatore, []cloudranges.Fonte, error) {
		return etichetteFinte{}, []cloudranges.Fonte{{Provider: "aws", Origine: "snapshot"}}, nil
	}
	stretta = func(_ context.Context, ip netip.Addr, _ int, _ time.Duration) (*tlsCert, error) {
		mu.Lock()
		amb.handsake++
		mu.Unlock()
		if n, ok := amb.tls[ip.String()]; ok {
			return &tlsCert{Nomi: n, Emittente: "CN=Test CA"}, nil
		}
		return nil, errors.New("connection refused")
	}
	limiteRIPE = &enrich.Limitatore{Max: 1000, Finestra: time.Millisecond}
	limiteRDAP = &enrich.Limitatore{Max: 1000, Finestra: time.Millisecond}
	verificaIP = func(netip.Addr) error { return nil }
	enrich.PermettiDocumentazione = true
	muBootstrap.Lock()
	cacheBootstrap = map[string]voceBootstrap{}
	muBootstrap.Unlock()
	muHolder.Lock()
	holders = map[int64]voceHolder{}
	muHolder.Unlock()
	t.Cleanup(func() {
		nuovoInterrogatore, caricaCloud, stretta, limiteRIPE, limiteRDAP, verificaIP = vDNS, vCloud, vTLS, vRIPE, vRDAP, vVer
		enrich.PermettiDocumentazione = false
	})
	return amb
}

func ripeAS64500() *ripeFinto {
	return &ripeFinto{dati: map[string]map[string]string{
		"announced-prefixes": {"AS64500": `{"prefixes":[{"prefix":"203.0.113.0/30"},{"prefix":"198.51.100.0/31"},{"prefix":"10.20.0.0/16"},{"prefix":"2001:db8::/32"},{"prefix":"not-a-prefix"}]}`},
		"as-overview":        {"AS64500": `{"holder":"EXAMPLE-AS - Example S.p.A."}`},
		"network-info":       {"203.0.113.0": `{"asns":["64500"],"prefix":"203.0.113.0/24"}`},
		"searchcomplete": {"Example S.p.A.": `{"categories":[{"category":"ASNs","suggestions":[{"value":"AS64500","description":"EXAMPLE-AS"},{"value":"AS64501","description":"EXAMPLE-BACKUP"}]},
{"category":"Countries","suggestions":[{"value":"IT"}]}]}`},
	}}
}

func esegui(t *testing.T, cfg string) plugincontract.Output {
	t.Helper()
	out, err := netblockrecon{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findings(t *testing.T, out plugincontract.Output) []plugincontract.Finding {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("uscita findings assente: %v", out.Data["result"])
	}
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	_ = json.Unmarshal(b, &fs)
	return fs
}
