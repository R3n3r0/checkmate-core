package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// dnsFinto risponde da una tabella.
type dnsFinto struct {
	cname map[string]string
	ip    map[string][]string
	err   map[string]error
}

func (d dnsFinto) LookupCNAME(_ context.Context, h string) (string, error) {
	if err := d.err[h]; err != nil {
		return "", err
	}
	if _, ok := d.ip[h]; !ok {
		return "", &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	}
	if c, ok := d.cname[h]; ok {
		return c + ".", nil
	}
	return h + ".", nil
}

func (d dnsFinto) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	if err := d.err[h]; err != nil {
		return nil, err
	}
	l, ok := d.ip[h]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	}
	var out []netip.Addr
	for _, s := range l {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// rangeFinti: gli IP 104.16.x sono di Cloudflare.
type rangeFinti struct{}

func (rangeFinti) Edge(ip netip.Addr) string {
	if netip.MustParsePrefix("104.16.0.0/13").Contains(ip) {
		return "cloudflare"
	}
	return ""
}

func pagina(titolo, nonce string) string {
	return `<!doctype html><html><head><title>` + titolo + `</title><meta name="csrf" content="` + nonce + `"></head><body><h1>` + titolo + `</h1><p>Benvenuto nel sito, richiesta numero ` + fmt.Sprint(len(nonce)*7) + `</p></body></html>`
}

var contatore atomic.Int64

func nonce() string {
	return fmt.Sprintf("%032x", contatore.Add(1)*7919)
}

// prepara monta DNS, intervalli e server finti, e ritorna una funzione che
// ripristina tutto.
func prepara(t *testing.T, d dnsFinto, perIP map[string]*httptest.Server) {
	t.Helper()
	ris, dl, ci := nuovoRisolutore, dial, caricaIntervalli
	t.Cleanup(func() { nuovoRisolutore, dial, caricaIntervalli = ris, dl, ci })
	nuovoRisolutore = func() risolutore { return d }
	caricaIntervalli = func(context.Context, bool) (etichettatore, []string, error) { return rangeFinti{}, nil, nil }
	dial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		ip, _, _ := net.SplitHostPort(addr)
		srv, ok := perIP[ip]
		if !ok {
			return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("connection refused")}
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
}

func server(t *testing.T, gestore http.HandlerFunc) *httptest.Server {
	s := httptest.NewTLSServer(gestore)
	t.Cleanup(s.Close)
	return s
}

func esegui(t *testing.T, cfg string, dati map[string]any) plugincontract.Output {
	t.Helper()
	out, err := edgeshield{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg), Data: dati})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func findingsDi(t *testing.T, out plugincontract.Output) map[string]map[string]any {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		b, _ := json.Marshal(out.Data["result"])
		t.Fatalf("uscita findings assente: %s", b)
	}
	m := map[string]map[string]any{}
	for _, x := range v.([]any) {
		f := x.(map[string]any)
		if f["kind"] != kindEdge {
			t.Errorf("kind %v", f["kind"])
		}
		m[f["asset"].(string)+" "+f["key"].(string)] = f
	}
	return m
}

func scenario(t *testing.T) {
	edge := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "8a1b2c3d4e5f-MXP")
		w.Header().Set("Server", "cloudflare")
		io.WriteString(w, pagina("Negozio "+r.Host, nonce()))
	})
	akamai := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "AkamaiGHost")
		io.WriteString(w, pagina("Portale", nonce()))
	})
	origine := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		if r.Host == "shop.example.com" {
			io.WriteString(w, pagina("Negozio shop.example.com", nonce()))
			return
		}
		io.WriteString(w, pagina("Welcome to nginx!", nonce()))
	})
	altro := server(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, pagina("Un altro sito", nonce()))
	})
	diretto := server(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache")
		io.WriteString(w, pagina("Intranet", nonce()))
	})
	prepara(t, dnsFinto{
		cname: map[string]string{"shop.example.com": "shop.example.com.cdn.cloudflare.net", "portal.example.com": "portal.example.com.edgekey.net"},
		ip: map[string][]string{
			"shop.example.com":   {"104.16.0.1"},
			"api.example.com":    {"203.0.113.5", "104.16.0.2"},
			"plain.example.com":  {"192.0.2.10"},
			"portal.example.com": {"23.0.0.1"},
			"dead.example.com":   {"192.0.2.99"},
		},
	}, map[string]*httptest.Server{
		"104.16.0.1": edge, "104.16.0.2": edge, "203.0.113.5": edge,
		"23.0.0.1": akamai, "192.0.2.10": diretto,
		"198.51.100.20": origine, "198.51.100.21": altro,
	})
}
