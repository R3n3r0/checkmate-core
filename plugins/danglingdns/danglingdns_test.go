package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

const resolverTest = "192.0.2.53:53"

// dnsFinto risponde da una tabella "server nome TIPO": nessuna query vera.
// Una voce assente vale NOERROR senza record (NODATA).
type dnsFinto struct {
	mu       sync.Mutex
	risposte map[string]*dns.Msg
	errori   map[string]error
	chiesti  []string
}

func nuovoDNS() *dnsFinto {
	return &dnsFinto{risposte: map[string]*dns.Msg{}, errori: map[string]error{}}
}

func (f *dnsFinto) Chiedi(_ context.Context, server, nome string, tipo uint16, ricorsiva bool) (*dns.Msg, error) {
	k := server + " " + nomeDi(nome) + " " + dns.TypeToString[tipo]
	f.mu.Lock()
	f.chiesti = append(f.chiesti, fmt.Sprintf("%s rd=%v", k, ricorsiva))
	f.mu.Unlock()
	if err := f.errori[k]; err != nil {
		return nil, err
	}
	if m, ok := f.risposte[k]; ok {
		return m.Copy(), nil
	}
	return &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: dns.RcodeSuccess}}, nil
}

// imposta registra la risposta: rcode, autorita', record di answer e di
// authority in forma testuale ("nome TIPO dato").
func (f *dnsFinto) imposta(server, nome, tipo string, rcode int, aa bool, answer []string, autorita []string) {
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Rcode: rcode, Authoritative: aa}}
	for _, s := range answer {
		m.Answer = append(m.Answer, rr(s))
	}
	for _, s := range autorita {
		m.Ns = append(m.Ns, rr(s))
	}
	f.risposte[server+" "+nome+" "+tipo] = m
}

// r imposta una risposta del resolver.
func (f *dnsFinto) r(nome, tipo string, rcode int, answer ...string) {
	f.imposta(resolverTest, nome, tipo, rcode, false, answer, nil)
}

func rr(s string) dns.RR {
	campi := strings.Fields(s)
	x, err := dns.NewRR(campi[0] + ". 300 IN " + strings.Join(campi[1:], " "))
	if err != nil {
		panic(err)
	}
	return x
}

// etichetteFinte etichetta come AWS il 3.5.0.0/16 e come Cloudflare il
// 104.16.0.0/13.
type etichetteFinte struct{}

func (etichetteFinte) Cerca(ip netip.Addr) []cloudranges.Etichetta {
	switch {
	case netip.MustParsePrefix("3.5.0.0/16").Contains(ip):
		return []cloudranges.Etichetta{{Provider: "aws", Servizio: "EC2", Regione: "eu-south-1", Prefisso: "3.5.0.0/16"}}
	case netip.MustParsePrefix("104.16.0.0/13").Contains(ip):
		return []cloudranges.Etichetta{{Provider: "cloudflare", Prefisso: "104.16.0.0/13"}}
	}
	return nil
}

// registroFinto e' un finto IANA + registro RDAP.
type registroFinto struct {
	srv    *httptest.Server
	mu     sync.Mutex
	domini map[string]string // nome -> JSON
	guasto bool
	visite int
}

func avviaRDAP(t *testing.T, domini map[string]string) *registroFinto {
	t.Helper()
	r := &registroFinto{domini: domini}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/dns.json" {
			io.WriteString(w, `{"services":[[["com","net"],["`+r.srv.URL+`/rdap/"]]]}`)
			return
		}
		r.mu.Lock()
		r.visite++
		guasto := r.guasto
		r.mu.Unlock()
		if guasto {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		nome := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
		body, ok := r.domini[nome]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		io.WriteString(w, body)
	}))
	t.Cleanup(r.srv.Close)
	t.Setenv(EnvURLBootstrap, r.srv.URL+"/dns.json")
	return r
}

type ambiente struct {
	dns   *dnsFinto
	rdap  *registroFinto
	sonde map[string]bool // ip -> risponde
}

func installa(t *testing.T, rdap map[string]string) *ambiente {
	t.Helper()
	a := &ambiente{dns: nuovoDNS(), rdap: avviaRDAP(t, rdap), sonde: map[string]bool{}}
	vI, vC, vS, vR := nuoviInterrogatori, caricaCloud, sondaTCP, resolvConf
	nuoviInterrogatori = func(bool, time.Duration) (interrogatore, interrogatore) { return a.dns, a.dns }
	caricaCloud = func(context.Context, bool, []string) (etichettatore, []string, error) {
		return etichetteFinte{}, nil, nil
	}
	var mu sync.Mutex
	sondaTCP = func(_ context.Context, ip netip.Addr, _ int, _ time.Duration) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return a.sonde[ip.String()], nil
	}
	conf := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(conf, []byte("nameserver 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolvConf = conf
	t.Cleanup(func() { nuoviInterrogatori, caricaCloud, sondaTCP, resolvConf = vI, vC, vS, vR })
	return a
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	b, _ := json.Marshal(out)
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}

func prova(cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	raw, _ := json.Marshal(cfg)
	return danglingdns{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: dati})
}

func perChiave(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok {
		t.Fatalf("manca l'uscita findings: %v", out.Data["result"])
	}
	m := map[string]map[string]any{}
	for _, v := range lista {
		f := v.(map[string]any)
		if f["kind"] != kindDangling {
			t.Errorf("kind = %v", f["kind"])
		}
		m[f["asset"].(string)+" "+f["key"].(string)] = f
	}
	return m
}
