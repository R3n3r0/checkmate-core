package main

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestManifest(t *testing.T) {
	m := browsercrawl{}.Manifest()
	if !m.NetguardProxy {
		t.Error("NetguardProxy deve essere true")
	}
	if m.RawNetwork {
		t.Error("RawNetwork deve essere false (rete via proxy netguard)")
	}
	if m.APIVersion != plugincontract.APIVersion || plugincontract.APIVersion != 1 {
		t.Errorf("APIVersion %d", m.APIVersion)
	}
	if len(m.Requires) != 1 || m.Requires[0] != percorsoChromium {
		t.Errorf("Requires %v", m.Requires)
	}
	attesi := map[plugincontract.Effect]bool{
		plugincontract.EffectNetPublic: true, plugincontract.EffectNetPrivate: true,
		plugincontract.EffectIntrusive: true, plugincontract.EffectSecrets: true,
	}
	if len(m.Effects) != len(attesi) {
		t.Errorf("Effects %v", m.Effects)
	}
	for _, e := range m.Effects {
		if !attesi[e] {
			t.Errorf("effetto inatteso %q", e)
		}
	}
	// L'unico finding emesso e' l'alert «serve interazione umana» (login.go):
	// la porta findings standard deve esserci, cosi' il layer di conoscenza lo
	// ingerisce dal flow.
	var conFindings bool
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort {
			conFindings = true
		}
	}
	if !conFindings {
		t.Error("manca la porta findings per l'alert «serve interazione umana»")
	}
	manifestcheck.Esempi(t, m, func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cc, err := leggiConfig(b)
		if err != nil {
			return err
		}
		_, err = valida(cc)
		return err
	})
}

func TestArgomenti(t *testing.T) {
	a := strings.Join(argomenti(opzioniBrowser{proxyHost: "127.0.0.1:1", larghezza: 800, altezza: 600}, "/tmp/p"), " ")
	for _, atteso := range []string{
		"--proxy-server=http://127.0.0.1:1", "--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND", "--remote-debugging-pipe",
		"--disable-quic", "--no-sandbox", "--window-size=800,600",
		"disable_non_proxied_udp",
	} {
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
