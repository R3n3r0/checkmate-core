package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestArgomenti(t *testing.T) {
	a := strings.Join(argomenti(opzioniBrowser{proxyHost: "127.0.0.1:1", larghezza: 800, altezza: 600}, "/tmp/p"), " ")
	for _, atteso := range []string{"--proxy-server=http://127.0.0.1:1", "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND", "--remote-debugging-pipe", "--disable-quic", "--window-size=800,600"} {
		if !strings.Contains(a, atteso) {
			t.Errorf("manca %s", atteso)
		}
	}
	if strings.Contains(a, "--remote-debugging-port") {
		t.Error("nessuna porta DevTools in ascolto")
	}
}

func TestAmbienteSenzaProxy(t *testing.T) {
	env := ambienteSenzaProxy([]string{"PATH=/bin", "HTTPS_PROXY=http://x", "no_proxy=*", "TZ=UTC"})
	if strings.Join(env, ",") != "PATH=/bin,TZ=UTC" {
		t.Fatalf("ambiente %v", env)
	}
}

func TestCDPMessaggioTroppoGrande(t *testing.T) {
	vecchio := maxMessaggio
	maxMessaggio = 1 << 20
	t.Cleanup(func() { maxMessaggio = vecchio })
	r, w := io.Pipe()
	c := nuovoCDP(r, io.Discard)
	go func() {
		w.Write(make([]byte, maxMessaggio+10))
		w.Close()
	}()
	if _, ok := c.Evento(context.Background()); ok {
		t.Fatal("atteso il canale chiuso")
	}
	if !c.Chiuso() {
		t.Fatal("canale non chiuso")
	}
}

func TestEsempiManifest(t *testing.T) {
	m := webscreenshot{}.Manifest()
	if !m.NetguardProxy || len(m.Requires) != 1 || m.Requires[0] != percorsoChromium {
		t.Fatalf("manifest: proxy %v requires %v", m.NetguardProxy, m.Requires)
	}
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("web-screenshot è una vista: niente finding")
		}
	}
	manifestcheck.Esempi(t, m, func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
