package plugins

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// capRunner è un plugin finto che dichiara delle capability.
type capRunner struct {
	fakeRunner
	caps []string
}

func (c *capRunner) Manifest() plugincontract.Manifest {
	m := c.fakeRunner.Manifest()
	m.Capabilities = c.caps
	return m
}

// caricamenti registra con quali capability il servizio avvia il plugin.
type caricamenti struct {
	mu    sync.Mutex
	viste [][]string
	rompi bool
}

func (c *caricamenti) loader(dichiarate []string) (Loader, CapLoader) {
	senza := func(string, pluginhost.Runtime, string) (pluginhost.Runner, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.viste = append(c.viste, nil)
		return &capRunner{fakeRunner{name: "lan", rt: pluginhost.RuntimeSubprocess}, dichiarate}, nil
	}
	con := func(_ string, _ pluginhost.Runtime, _ string, caps []string) (pluginhost.Runner, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.rompi {
			return nil, errors.New("capset: operation not permitted")
		}
		c.viste = append(c.viste, caps)
		return &capRunner{fakeRunner{name: "lan", rt: pluginhost.RuntimeSubprocess}, dichiarate}, nil
	}
	return senza, con
}

func (c *caricamenti) ultime() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.viste[len(c.viste)-1]
}

// servizioConRootfs prepara un servizio con un rootfs "lan" e il binario.
func servizioConRootfs(t *testing.T, reg *pluginhost.Registry, c *caricamenti, dichiarate []string) (*Service, string) {
	t.Helper()
	deps := t.TempDir()
	if err := os.MkdirAll(filepath.Join(deps, "lan"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "lan.bin")
	if err := os.WriteFile(bin, []byte("binario"), 0o700); err != nil {
		t.Fatal(err)
	}
	senza, con := c.loader(dichiarate)
	return NewService(memDB(t), reg, t.TempDir()).WithDepsDir(deps).WithLoader(senza).WithCapLoader(con), bin
}

// Il plugin che chiede una capability si installa senza; l'amministratore la
// concede, il plugin si ricarica con quella e così a ogni avvio; una
// capability non dichiarata o non concedibile si rifiuta; un binario
// diverso perde la concessione.
func TestConcessioneCapabilities(t *testing.T) {
	reg := pluginhost.NewRegistry()
	c := &caricamenti{}
	svc, bin := servizioConRootfs(t, reg, c, []string{"net_bind_service"})
	rec, err := svc.install(bin, installOpts{runtime: pluginhost.RuntimeSubprocess, trust: model.TrustUntrusted, rootFS: "lan"})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if rec.CapabilitiesRequested != `["CAP_NET_BIND_SERVICE"]` || rec.CapabilitiesGranted != "" || c.ultime() != nil {
		t.Fatalf("all'installazione: richieste %q concesse %q, avvio con %v", rec.CapabilitiesRequested, rec.CapabilitiesGranted, c.ultime())
	}
	st, err := svc.Capabilities("lan@subprocess")
	if err != nil || !st.Grantable || len(st.Granted) != 0 || strings.Join(st.Allowed, ",") != "CAP_NET_BIND_SERVICE,CAP_NET_RAW" {
		t.Fatalf("stato: %#v %v", st, err)
	}

	for _, sbagliata := range [][]string{{"CAP_NET_RAW"}, {"CAP_SYS_ADMIN"}} {
		if _, err := svc.ConcediCapabilities("lan@subprocess", sbagliata, "admin@example.com"); !errors.Is(err, ErrCapability) {
			t.Fatalf("%v concessa: %v", sbagliata, err)
		}
	}
	if _, err := svc.ConcediCapabilities("nessuno@subprocess", nil, "x"); !errors.Is(err, ErrPluginNonTrovato) {
		t.Fatalf("plugin inesistente: %v", err)
	}

	// Il loader fallisce: la concessione non si salva e resta il plugin di prima.
	c.rompi = true
	if _, err := svc.ConcediCapabilities("lan@subprocess", []string{"CAP_NET_BIND_SERVICE"}, "admin@example.com"); !errors.Is(err, ErrCapability) {
		t.Fatalf("avvio fallito: %v", err)
	}
	if st, _ := svc.Capabilities("lan@subprocess"); len(st.Granted) != 0 || !reg.Has("lan@subprocess") {
		t.Fatalf("dopo un avvio fallito: %#v", st)
	}
	c.rompi = false

	st, err = svc.ConcediCapabilities("lan@subprocess", []string{"cap_net_bind_service"}, "admin@example.com")
	if err != nil || strings.Join(st.Granted, ",") != "CAP_NET_BIND_SERVICE" || st.GrantedBy != "admin@example.com" || st.GrantedAt == nil {
		t.Fatalf("concessione: %#v %v", st, err)
	}
	if strings.Join(c.ultime(), ",") != "CAP_NET_BIND_SERVICE" || !reg.Has("lan@subprocess") {
		t.Fatalf("ricarica con %v", c.ultime())
	}
	if out, err := reg.Execute(context.Background(), "lan@subprocess", plugincontract.Input{}); err != nil {
		t.Fatalf("il plugin ricaricato non risponde: %v %v", out, err)
	}

	// Al riavvio il plugin riparte con la concessione.
	reg2 := pluginhost.NewRegistry()
	senza, con := c.loader([]string{"net_bind_service"})
	svc2 := NewService(svc.db, reg2, t.TempDir()).WithDepsDir(svc.depsDir).WithLoader(senza).WithCapLoader(con)
	if n := svc2.LoadEnabled(); n != 1 || strings.Join(c.ultime(), ",") != "CAP_NET_BIND_SERVICE" {
		t.Fatalf("riavvio: %d caricati, capability %v", n, c.ultime())
	}

	// Binario sostituito (stesso percorso, checksum registrato diverso): la
	// concessione non vale più.
	if err := svc.db.Model(&model.InstalledPlugin{}).Where("entry_id = ?", "lan@subprocess").
		Update("capabilities_checksum", strings.Repeat("0", 64)).Error; err != nil {
		t.Fatal(err)
	}
	reg3 := pluginhost.NewRegistry()
	svc3 := NewService(svc.db, reg3, t.TempDir()).WithDepsDir(svc.depsDir).WithLoader(senza).WithCapLoader(con)
	if n := svc3.LoadEnabled(); n != 1 || c.ultime() != nil {
		t.Fatalf("binario diverso: %d caricati, capability %v", n, c.ultime())
	}

	// Revoca.
	st, err = svc.ConcediCapabilities("lan@subprocess", nil, "admin@example.com")
	if err != nil || len(st.Granted) != 0 || c.ultime() != nil {
		t.Fatalf("revoca: %#v %v (avvio con %v)", st, err, c.ultime())
	}
}

// Un plugin che chiede una capability che non si concede a nessuno non si
// installa; senza rootfs una capability non si concede.
func TestCapabilitiesAllInstallazione(t *testing.T) {
	reg := pluginhost.NewRegistry()
	c := &caricamenti{}
	svc, bin := servizioConRootfs(t, reg, c, []string{"CAP_SYS_ADMIN"})
	if _, err := svc.install(bin, installOpts{runtime: pluginhost.RuntimeSubprocess, trust: model.TrustUntrusted, rootFS: "lan"}); err == nil || !strings.Contains(err.Error(), "non concedibile") {
		t.Fatalf("CAP_SYS_ADMIN installato: %v", err)
	}
	if reg.Has("lan@subprocess") {
		t.Fatal("il plugin rifiutato non deve restare nel registry")
	}

	reg2 := pluginhost.NewRegistry()
	svc2, bin2 := servizioConRootfs(t, reg2, &caricamenti{}, []string{"CAP_NET_RAW"})
	if _, err := svc2.install(bin2, installOpts{runtime: pluginhost.RuntimeSubprocess, trust: model.TrustUntrusted}); err != nil {
		t.Fatalf("install senza rootfs: %v", err)
	}
	st, _ := svc2.Capabilities("lan@subprocess")
	if st.Grantable || !strings.Contains(st.Reason, "rootfs") {
		t.Fatalf("senza rootfs: %#v", st)
	}
	if _, err := svc2.ConcediCapabilities("lan@subprocess", []string{"CAP_NET_RAW"}, "admin"); !errors.Is(err, ErrCapability) {
		t.Fatalf("concessa senza rootfs: %v", err)
	}
}
