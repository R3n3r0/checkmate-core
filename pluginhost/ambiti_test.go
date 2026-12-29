package pluginhost

import (
	"context"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// ambitiPluginSource è un plugin che riporta l'ambito di netguard che vede
// durante l'esecuzione, e aspetta un poco per sovrapporsi a un'altra.
const ambitiPluginSource = `package main

import (
	"context"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

type p struct{}

func (p) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: "ambiti", Version: "0.0.1", APIVersion: plugincontract.APIVersion, Category: plugincontract.CategoryScan}
}

func (p) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	time.Sleep(300 * time.Millisecond)
	a := netguard.AmbitoCorrente()
	if a == nil {
		return plugincontract.Output{Data: map[string]any{"ambito": "nessuno"}}, nil
	}
	modo := "applica"
	if a.Registra() {
		modo = "registra"
	}
	return plugincontract.Output{Data: map[string]any{"ambito": modo + ":" + strings.Join(a.Voci(), ",")}}, nil
}

func main() { serve.Serve(p{}) }
`

// Gli ambiti arrivano al solo processo dell'esecuzione che li porta: due
// nodi in parallelo, su due processi, vedono ciascuno i suoi, e la chiamata
// dopo, senza NetScope, non ne vede nessuno.
func TestAmbitiPerEsecuzione(t *testing.T) {
	bin := buildTestPlugin(t, ambitiPluginSource)
	a, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if !a.ApplicaAmbiti() {
		t.Fatal("l'SDK dice nell'handshake che applica gli ambiti")
	}

	visto := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for nome, c := range map[string]struct {
		r     *SubprocessRunner
		scope *plugincontract.NetScope
	}{
		"rosso": {a, &plugincontract.NetScope{Mode: "applica", Targets: []string{"*.rosso.example", "10.1.0.0/16"}}},
		"blu":   {b, &plugincontract.NetScope{Mode: "registra", Targets: []string{"blu.example"}}},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := c.r.Execute(context.Background(), plugincontract.Input{NetScope: c.scope})
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			visto[nome], _ = out.Data["ambito"].(string)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if visto["rosso"] != "applica:*.rosso.example,10.1.0.0/16" || visto["blu"] != "registra:blu.example" {
		t.Fatalf("ambiti visti: %v", visto)
	}
	for _, r := range []*SubprocessRunner{a, b} {
		out, err := r.Execute(context.Background(), plugincontract.Input{})
		if err != nil {
			t.Fatal(err)
		}
		if out.Data["ambito"] != "nessuno" {
			t.Fatalf("la chiamata senza NetScope vede %v", out.Data["ambito"])
		}
	}
}
