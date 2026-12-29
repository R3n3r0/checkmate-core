package pluginhost

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
)

func TestTruncateUTF8(t *testing.T) {
	s := "aèb" // è occupa due byte: 1..2
	if got := truncateUTF8(s, 2); got != "a" {
		t.Fatalf("taglio dentro un carattere: %q", got)
	}
	if got := truncateUTF8(s, 3); got != "aè" {
		t.Fatalf("taglio al confine: %q", got)
	}
	if got := truncateUTF8(s, 10); got != s {
		t.Fatalf("stringa corta modificata: %q", got)
	}
}

func TestSanitizeManifestContext(t *testing.T) {
	m := SanitizeManifest(plugincontract.Manifest{Context: []string{"asset_meta", "segreti", "asset_meta", ""}})
	if len(m.Context) != 1 || m.Context[0] != plugincontract.ContextAssetMeta {
		t.Fatalf("Context = %v, atteso solo asset_meta", m.Context)
	}
	if !m.WantsContext(plugincontract.ContextAssetMeta) || m.WantsContext("segreti") {
		t.Fatal("WantsContext non coerente con il filtro")
	}
	if SanitizeManifest(plugincontract.Manifest{Context: []string{"x"}}).Context != nil {
		t.Fatal("un contesto sconosciuto deve sparire")
	}
}

func TestSanitizeManifestEffects(t *testing.T) {
	e := func(v ...plugincontract.Effect) []plugincontract.Effect { return v }
	casi := []struct {
		nome       string
		in, atteso []plugincontract.Effect
	}{
		{"nessuno", nil, nil},
		{"noti in ordine", e("secrets", "net:public"), e("secrets", "net:public")},
		{"sconosciuti e doppioni", e("net:public", "rete", "", "net:public", "intrusive"), e("net:public", "intrusive")},
		{"none da solo", e("none", "none"), e("none")},
		{"none con altri", e("none", "writes:external"), e("writes:external")},
		{"solo sconosciuti", e("tutto", "NET:PUBLIC"), nil},
	}
	for _, c := range casi {
		got := SanitizeManifest(plugincontract.Manifest{Effects: c.in}).Effects
		if len(got) != len(c.atteso) || (got == nil) != (c.atteso == nil) {
			t.Errorf("%s: Effects = %v, atteso %v", c.nome, got, c.atteso)
			continue
		}
		for i := range got {
			if got[i] != c.atteso[i] {
				t.Errorf("%s: Effects = %v, atteso %v", c.nome, got, c.atteso)
				break
			}
		}
	}
	// Un manifest di soli valori sconosciuti resta prudente.
	m := SanitizeManifest(plugincontract.Manifest{Effects: e("tutto")})
	if m.EffectsDeclared() || !m.HasEffect(plugincontract.EffectIntrusive) {
		t.Fatal("effetti sconosciuti: atteso il default prudente")
	}
}

func TestSanitizeManifestExamples(t *testing.T) {
	big := `{"x":"` + strings.Repeat("a", plugincontract.MaxExampleBytes) + `"}`
	m := plugincontract.Manifest{Name: "p", Examples: []plugincontract.Example{
		{Title: "ok", Config: json.RawMessage(`{"host":"example.com"}`), Chain: []string{" nmap-scan ", "", "notify"}},
		{Title: "senza config"},
		{Title: "array", Config: json.RawMessage(`[1,2]`)},
		{Title: "rotto", Config: json.RawMessage(`{"a":`)},
		{Title: "troppo grande", Config: json.RawMessage(big)},
		{Title: "   ", Config: json.RawMessage(`{}`)},
		{Title: strings.Repeat("t", 500), Description: strings.Repeat("d", 5000), Chain: make([]string, 50)},
	}}
	got := SanitizeManifest(m).Examples
	titles := []string{}
	for _, e := range got {
		titles = append(titles, e.Title[:min(len(e.Title), 12)])
	}
	if len(got) != 3 || got[0].Title != "ok" || got[1].Title != "senza config" {
		t.Fatalf("esempi tenuti: %v", titles)
	}
	if strings.Join(got[0].Chain, ",") != "nmap-scan,notify" {
		t.Fatalf("catena: %v", got[0].Chain)
	}
	if len(got[2].Title) != maxExampleTitle || len(got[2].Description) != maxExampleDescription || len(got[2].Chain) != 0 {
		t.Fatalf("limiti di testo: titolo %d, descrizione %d, catena %d", len(got[2].Title), len(got[2].Description), len(got[2].Chain))
	}
}

func TestSanitizeManifestMaxExamplesAndDetails(t *testing.T) {
	var ex []plugincontract.Example
	for range plugincontract.MaxExamples + 5 {
		ex = append(ex, plugincontract.Example{Title: "e", Config: json.RawMessage(`{}`)})
	}
	details := strings.Repeat("è", plugincontract.MaxDetailsBytes) // il doppio del limite in byte
	got := SanitizeManifest(plugincontract.Manifest{Examples: ex, Details: details})
	if len(got.Examples) != plugincontract.MaxExamples {
		t.Fatalf("esempi: %d, attesi %d", len(got.Examples), plugincontract.MaxExamples)
	}
	if len(got.Details) > plugincontract.MaxDetailsBytes || !utf8.ValidString(got.Details) {
		t.Fatalf("details: %d byte, utf8 valido %v", len(got.Details), utf8.ValidString(got.Details))
	}
	if g := SanitizeManifest(plugincontract.Manifest{Name: "x"}); g.Examples != nil || g.Details != "" {
		t.Fatalf("manifest senza esempi modificato: %+v", g)
	}
}

type staticRunner struct{ m plugincontract.Manifest }

func (s staticRunner) Manifest() plugincontract.Manifest { return s.m }
func (s staticRunner) Runtime() Runtime                  { return RuntimeSubprocess }
func (s staticRunner) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (s staticRunner) Close() error { return nil }

func TestRegisterAppliesManifestLimits(t *testing.T) {
	r := NewRegistry()
	m := plugincontract.Manifest{Name: "p", Examples: []plugincontract.Example{{Title: "x", Config: json.RawMessage(`"no"`)}}, Details: strings.Repeat("a", plugincontract.MaxDetailsBytes+10)}
	e, err := r.Register(staticRunner{m})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := r.ManifestOf(e.ID)
	if got.Examples != nil || len(got.Details) != plugincontract.MaxDetailsBytes {
		t.Fatalf("limiti non applicati alla registrazione: %d esempi, %d byte", len(got.Examples), len(got.Details))
	}
}
