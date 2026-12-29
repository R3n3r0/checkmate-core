package plugins

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// fakeRunnerRaw implementa pluginhost.Runner con RawNetwork configurabile, per
// verificare la risoluzione dell'override netns per tipo di plugin.
type fakeRunnerRaw struct {
	name string
	rt   pluginhost.Runtime
	raw  bool
}

func (f *fakeRunnerRaw) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: f.name, APIVersion: plugincontract.APIVersion, RawNetwork: f.raw}
}
func (f *fakeRunnerRaw) Runtime() pluginhost.Runtime { return f.rt }
func (f *fakeRunnerRaw) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (f *fakeRunnerRaw) Close() error { return nil }

// TestModalitaNetns verifica la tabella di risoluzione dell'override per tipo:
// scanner raw → "ambito", tutti gli altri → "proxy".
func TestModalitaNetns(t *testing.T) {
	casi := []struct {
		raw  bool
		vuol string
	}{
		{raw: true, vuol: pluginhost.NetnsOverrideAmbito},
		{raw: false, vuol: pluginhost.NetnsOverrideProxy},
	}
	for _, c := range casi {
		got := modalitaNetns(plugincontract.Manifest{RawNetwork: c.raw})
		if got != c.vuol {
			t.Fatalf("raw=%v: override %q, atteso %q", c.raw, got, c.vuol)
		}
	}
}

// TestOverrideDaRecord verifica la risoluzione dal manifest persistito e il
// fallback sicuro ("", euristica del loader) quando il manifest non si legge.
func TestOverrideDaRecord(t *testing.T) {
	raw := model.InstalledPlugin{ManifestJSON: `{"name":"nmap-scan","raw_network":true}`}
	if got := overrideDaRecord(raw); got != pluginhost.NetnsOverrideAmbito {
		t.Fatalf("manifest raw: override %q, atteso %q", got, pluginhost.NetnsOverrideAmbito)
	}
	nonRaw := model.InstalledPlugin{ManifestJSON: `{"name":"http-headers"}`}
	if got := overrideDaRecord(nonRaw); got != pluginhost.NetnsOverrideProxy {
		t.Fatalf("manifest non-raw: override %q, atteso %q", got, pluginhost.NetnsOverrideProxy)
	}
	for _, m := range []string{"", "non-json"} {
		if got := overrideDaRecord(model.InstalledPlugin{ManifestJSON: m}); got != "" {
			t.Fatalf("manifest %q: override %q, atteso vuoto (fallback euristica)", m, got)
		}
	}
}

// TestNetnsModeRegistrato verifica che l'override risolto dal tipo arrivi al
// Binario del registry sia all'installazione sia al ricaricamento dal DB
// (LoadEnabled, che lo ricava dal manifest persistito). È indipendente dal flag
// PLUGIN_NETNS: l'override si fissa sempre, lo consuma solo il loader netns.
func TestNetnsModeRegistrato(t *testing.T) {
	loader := func(raw bool) Loader {
		return func(path string, rt pluginhost.Runtime, rootDir string) (pluginhost.Runner, error) {
			return &fakeRunnerRaw{name: path, rt: rt, raw: raw}, nil
		}
	}

	casi := []struct {
		nome string
		raw  bool
		vuol string
	}{
		{nome: "nmap-scan", raw: true, vuol: pluginhost.NetnsOverrideAmbito},
		{nome: "http-headers", raw: false, vuol: pluginhost.NetnsOverrideProxy},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			db := memDB(t)
			reg := pluginhost.NewRegistry()
			svc := NewService(db, reg, t.TempDir()).WithLoader(loader(c.raw))

			rec, err := svc.InstallFromPath(c.nome, pluginhost.RuntimeSubprocess, model.TrustUntrusted)
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			e, ok := reg.Get(rec.EntryID)
			if !ok {
				t.Fatalf("non registrato")
			}
			if e.Binario.NetnsMode != c.vuol {
				t.Fatalf("install: NetnsMode %q, atteso %q", e.Binario.NetnsMode, c.vuol)
			}

			// Ricaricamento dal DB: l'override si ricava dal manifest persistito.
			reg2 := pluginhost.NewRegistry()
			svc2 := NewService(db, reg2, t.TempDir()).WithLoader(loader(c.raw))
			if n := svc2.LoadEnabled(); n != 1 {
				t.Fatalf("LoadEnabled atteso 1, ottenuto %d", n)
			}
			e2, ok := reg2.Get(rec.EntryID)
			if !ok {
				t.Fatalf("non ricaricato dal DB")
			}
			if e2.Binario.NetnsMode != c.vuol {
				t.Fatalf("LoadEnabled: NetnsMode %q, atteso %q", e2.Binario.NetnsMode, c.vuol)
			}
		})
	}
}
