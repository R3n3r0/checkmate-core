package plugins

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// fakeRunner implementa pluginhost.Runner senza binari reali.
type fakeRunner struct {
	name string
	rt   pluginhost.Runtime
}

func (f *fakeRunner) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: f.name, APIVersion: plugincontract.APIVersion}
}
func (f *fakeRunner) Runtime() pluginhost.Runtime { return f.rt }
func (f *fakeRunner) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (f *fakeRunner) Close() error { return nil }

func memDB(t *testing.T) *gorm.DB {
	logger.InitLogger()
	// DSN in-memory unico per test (evita contaminazione tra test nello stesso processo).
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.AutoMigrate(&model.InstalledPlugin{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func fakeLoader(rt pluginhost.Runtime) Loader {
	return func(path string, r pluginhost.Runtime, rootDir string) (pluginhost.Runner, error) {
		return &fakeRunner{name: "demo", rt: r}, nil
	}
}

// TestTrustEnforcement verifica la regola: un .so richiede trust=trusted.
func TestTrustEnforcement(t *testing.T) {
	db := memDB(t)
	reg := pluginhost.NewRegistry()
	svc := NewService(db, reg, t.TempDir()).WithLoader(fakeLoader(pluginhost.RuntimeSo))

	if _, err := svc.InstallFromPath("x.so", pluginhost.RuntimeSo, model.TrustUntrusted); err == nil {
		t.Fatal("un .so untrusted doveva essere rifiutato")
	}
	if reg.Has("demo@so") {
		t.Fatal("il plugin rifiutato non doveva essere registrato")
	}
}

// TestInstallIdempotentAndPersist verifica install + persistenza + idempotenza +
// ricaricamento dal DB + uninstall.
func TestInstallIdempotentAndPersist(t *testing.T) {
	db := memDB(t)
	reg := pluginhost.NewRegistry()
	svc := NewService(db, reg, t.TempDir()).WithLoader(fakeLoader(pluginhost.RuntimeSubprocess))

	rec, err := svc.InstallFromPath("demo.bin", pluginhost.RuntimeSubprocess, model.TrustUntrusted)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if rec.EntryID != "demo@subprocess" {
		t.Fatalf("entryID inatteso: %s", rec.EntryID)
	}
	if !reg.Has("demo@subprocess") {
		t.Fatal("plugin non registrato dopo l'install")
	}

	// Idempotente: nessun duplicato.
	if _, err := svc.InstallFromPath("demo.bin", pluginhost.RuntimeSubprocess, model.TrustUntrusted); err != nil {
		t.Fatalf("re-install: %v", err)
	}
	var count int64
	db.Model(&model.InstalledPlugin{}).Count(&count)
	if count != 1 {
		t.Fatalf("attesa 1 riga, trovate %d", count)
	}

	// Ricaricamento dal DB in un registry pulito.
	reg2 := pluginhost.NewRegistry()
	svc2 := NewService(db, reg2, t.TempDir()).WithLoader(fakeLoader(pluginhost.RuntimeSubprocess))
	if n := svc2.LoadEnabled(); n != 1 {
		t.Fatalf("LoadEnabled: atteso 1, ottenuto %d", n)
	}
	if !reg2.Has("demo@subprocess") {
		t.Fatal("plugin non ricaricato dal DB")
	}

	// Uninstall.
	if err := svc2.Uninstall("demo@subprocess"); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if reg2.Has("demo@subprocess") {
		t.Fatal("plugin ancora registrato dopo uninstall")
	}
	db.Model(&model.InstalledPlugin{}).Count(&count)
	if count != 0 {
		t.Fatalf("attese 0 righe dopo uninstall, trovate %d", count)
	}
}

// TestUploadUntrustedRichiedeRootfs verifica che un upload non fidato senza
// rootfs venga rifiutato prima di essere scritto ed eseguito.
func TestUploadUntrustedRichiedeRootfs(t *testing.T) {
	db := memDB(t)
	reg := pluginhost.NewRegistry()
	loaded := false
	svc := NewService(db, reg, t.TempDir()).
		WithDepsDir(t.TempDir()).
		WithLoader(func(string, pluginhost.Runtime, string) (pluginhost.Runner, error) {
			loaded = true
			return &fakeRunner{name: "demo", rt: pluginhost.RuntimeSubprocess}, nil
		})

	for _, rootFS := range []string{"", "inesistente"} {
		if _, err := svc.Install("demo", strings.NewReader("bin"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", rootFS); err == nil {
			t.Fatalf("rootfs %q: upload non fidato senza sandbox accettato", rootFS)
		}
	}
	if loaded {
		t.Fatal("il plugin rifiutato è stato comunque eseguito per leggerne il manifest")
	}

	if _, err := svc.WithAllowUnsandboxed(true).Install("demo", strings.NewReader("bin"), pluginhost.RuntimeSubprocess, model.TrustUntrusted, "", ""); err != nil {
		t.Fatalf("con PLUGIN_ALLOW_UNSANDBOXED l'upload doveva passare: %v", err)
	}
}
