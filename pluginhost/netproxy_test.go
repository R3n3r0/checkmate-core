package pluginhost

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// proxyRunner e' un plugin che fa quello che fa trivy: usa la URL del proxy
// ricevuta in Input.Proxy per le sue richieste.
type proxyRunner struct {
	m     plugincontract.Manifest
	url   string
	visto chan string
}

func (r proxyRunner) Manifest() plugincontract.Manifest { return r.m }
func (r proxyRunner) Runtime() Runtime                  { return RuntimeSubprocess }
func (r proxyRunner) Close() error                      { return nil }
func (r proxyRunner) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	r.visto <- in.Proxy
	if in.Proxy == "" {
		return plugincontract.Output{}, nil
	}
	u, err := neturl.Parse(in.Proxy)
	if err != nil {
		return plugincontract.Output{}, err
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	ok, err := c.Get(r.url)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ok.Body.Close()
	ko, err := c.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		return plugincontract.Output{}, err
	}
	ko.Body.Close()
	return plugincontract.Output{Data: map[string]any{"ok": ok.StatusCode, "ko": ko.StatusCode}}, nil
}

func TestRegistryProxyNetguardPerEsecuzione(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	t.Setenv(envProxyNetguard, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()

	var avviato *netguard.Proxy
	orig := avviaProxyNetguard
	avviaProxyNetguard = func(a *netguard.Ambito) (*netguard.Proxy, error) {
		p, err := orig(a)
		avviato = p
		return p, err
	}
	t.Cleanup(func() { avviaProxyNetguard = orig })

	r := NewRegistry()
	run := proxyRunner{m: plugincontract.Manifest{Name: "con-proxy", NetguardProxy: true}, url: srv.URL, visto: make(chan string, 1)}
	e, err := r.Register(run)
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.Execute(context.Background(), e.ID, plugincontract.Input{Proxy: "http://u:p@127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	url := <-run.visto
	if url == "http://u:p@127.0.0.1:1" || netguard.ValidaURLProxy(url) != nil {
		t.Fatalf("URL del proxy non dell'host: %q", url)
	}
	if out.Data["ok"] != http.StatusOK || out.Data["ko"] != http.StatusForbidden {
		t.Fatalf("esiti %v: attesi 200 verso il server e 403 verso i metadata", out.Data)
	}
	if st := avviato.Statistiche(); st.Rifiutate != 1 {
		t.Fatalf("statistiche %+v", st)
	}
	// A esecuzione finita il proxy e' chiuso.
	if _, err := http.Get("http://" + avviato.Indirizzo()); err == nil {
		t.Fatal("proxy ancora in ascolto dopo l'esecuzione")
	}
}

// Senza la dichiarazione nel manifest nessun proxy, e un valore passato dal
// chiamante non arriva al plugin.
func TestRegistrySenzaProxyNetguard(t *testing.T) {
	r := NewRegistry()
	for _, c := range []struct {
		nome   string
		proxy  bool
		spento string
	}{{"senza-proxy", false, ""}, {"proxy-spento", true, "0"}} {
		t.Setenv(envProxyNetguard, c.spento)
		run := proxyRunner{m: plugincontract.Manifest{Name: c.nome, NetguardProxy: c.proxy}, visto: make(chan string, 1)}
		e, err := r.Register(run)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Execute(context.Background(), e.ID, plugincontract.Input{Proxy: "http://u:p@127.0.0.1:1"}); err != nil {
			t.Fatal(err)
		}
		if got := <-run.visto; got != "" {
			t.Fatalf("%s: Input.Proxy = %q, atteso vuoto", c.nome, got)
		}
	}
}
