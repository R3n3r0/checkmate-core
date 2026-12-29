package pluginhost

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// AlCambio scatta dopo un Register riuscito e un Unregister di un plugin
// presente, e la funzione può leggere il registry (niente lock tenuto).
func TestRegistryAlCambio(t *testing.T) {
	r := NewRegistry()
	var visti [][]string
	r.AlCambio(func() {
		visti = append(visti, ConEffetto(r.List(), plugincontract.EffectReadsAllData))
	})
	tutti := staticRunner{m: plugincontract.Manifest{Name: "tutti", Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData}}}
	if _, err := r.Register(tutti); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Register(tutti); err == nil {
		t.Fatal("doppione accettato")
	}
	if _, err := r.Register(staticRunner{m: plugincontract.Manifest{Name: "muto"}}); err != nil {
		t.Fatal(err)
	}
	r.Unregister("assente@subprocess")
	r.Unregister("tutti@subprocess")
	atteso := [][]string{{"tutti@subprocess"}, {"tutti@subprocess"}, nil}
	if len(visti) != len(atteso) {
		t.Fatalf("AlCambio chiamato %d volte, attese %d: %v", len(visti), len(atteso), visti)
	}
	for i := range atteso {
		if !slices.Equal(visti[i], atteso[i]) {
			t.Fatalf("chiamata %d: %v, atteso %v", i, visti[i], atteso[i])
		}
	}
}

// ConEffetto applica il default prudente: un plugin senza effetti
// dichiarati è di rete e intrusivo, ma non legge i dati di tutti.
func TestConEffetto(t *testing.T) {
	es := []Entry{
		{ID: "muto@so"},
		{ID: "report@builtin", Manifest: plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData}}},
		{ID: "puro@so", Manifest: plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectNone}}},
	}
	if got := ConEffetto(es, plugincontract.EffectReadsAllData); !slices.Equal(got, []string{"report@builtin"}) {
		t.Fatalf("reads:all-data: %v", got)
	}
	if got := ConEffetto(es, plugincontract.EffectIntrusive); !slices.Equal(got, []string{"muto@so"}) {
		t.Fatalf("intrusive: %v", got)
	}
}

// RegisterBinario tiene il binario e le capability nell'entry (una copia:
// chi le ha passate le può cambiare dopo), Register li lascia vuoti, e il
// JSON del registry non li mostra.
func TestRegistryBinario(t *testing.T) {
	r := NewRegistry()
	caps := []string{"CAP_NET_RAW"}
	if _, err := r.RegisterBinario(staticRunner{m: plugincontract.Manifest{Name: "inst"}}, Binario{Checksum: "abc", Capabilities: caps}); err != nil {
		t.Fatal(err)
	}
	caps[0] = "CAP_SYS_ADMIN"
	e, _ := r.Get("inst@subprocess")
	if e.Binario.Checksum != "abc" || !slices.Equal(e.Binario.Capabilities, []string{"CAP_NET_RAW"}) {
		t.Fatalf("binario dell'entry: %+v", e.Binario)
	}
	if _, err := r.Register(staticRunner{m: plugincontract.Manifest{Name: "muto"}}); err != nil {
		t.Fatal(err)
	}
	if e, _ := r.Get("muto@subprocess"); e.Binario.Checksum != "" || e.Binario.Capabilities != nil {
		t.Fatalf("Register senza binario: %+v", e.Binario)
	}
	b, err := json.Marshal(e)
	if err != nil || strings.Contains(string(b), "abc") || strings.Contains(string(b), "CAP_NET_RAW") {
		t.Fatalf("il binario finisce nel JSON del registry: %s (%v)", b, err)
	}
}
