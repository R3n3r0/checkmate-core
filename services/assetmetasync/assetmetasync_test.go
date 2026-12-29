package assetmetasync

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/plugins/examplekit"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/findingevents"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// registroFinto risponde solo per "altro@subprocess".
type registroFinto struct{ chiamate []string }

func (r *registroFinto) Execute(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
	r.chiamate = append(r.chiamate, id)
	return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
}
func (r *registroFinto) ManifestOf(id string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{Name: "altro"}, id == "altro@subprocess"
}
func (r *registroFinto) Get(id string) (pluginhost.Entry, bool) {
	return pluginhost.Entry{ID: id, Name: "altro"}, id == "altro@subprocess"
}
func (r *registroFinto) List() []pluginhost.Entry {
	return []pluginhost.Entry{{ID: "zeta@subprocess"}, {ID: "altro@subprocess"}}
}

// ambiente è il nodo con un database SQLite vero e l'audit in memoria.
type ambiente struct {
	exec  *Executor
	db    *gorm.DB
	store *assets.Store
	audit []model.AuditEvent
}

func nuovoAmbiente(t *testing.T) *ambiente {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "a.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AssetMeta{}, &model.Finding{}); err != nil {
		t.Fatal(err)
	}
	a := &ambiente{db: db, store: assets.NewStore(db)}
	a.exec = New(&registroFinto{})
	a.exec.Assets = a.store
	a.exec.Audit = func(e model.AuditEvent) { a.audit = append(a.audit, e) }
	a.exec.now = func() time.Time { return time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC) }
	return a
}

// nelRun è il contesto di un run del workflow 7.
func nelRun() context.Context {
	return findingevents.ConFase(context.Background(), findingevents.NuovaFase(42, 7))
}

func (a *ambiente) esegui(t *testing.T, ctx context.Context, cfg string, righe any) (plugincontract.Output, error) {
	t.Helper()
	return a.exec.Execute(ctx, ID, plugincontract.Input{Config: json.RawMessage(cfg), Data: map[string]any{PortRows: righe}})
}

func (a *ambiente) meta(t *testing.T, host string) model.AssetMeta {
	t.Helper()
	m, err := a.store.PerHost([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	return m[host]
}

func dtoReq(host, owner string, tags []string, crit, notes string) dto.AssetRequest {
	return dto.AssetRequest{Host: host, Owner: owner, Tags: tags, Criticality: crit, Notes: notes}
}

func righe(r ...map[string]any) []any {
	out := make([]any, len(r))
	for i, x := range r {
		out[i] = x
	}
	return out
}

func TestDecoratore(t *testing.T) {
	r := &registroFinto{}
	e := New(r)
	if _, err := e.Execute(context.Background(), "altro@subprocess", plugincontract.Input{}); err != nil || len(r.chiamate) != 1 {
		t.Fatalf("delega: %v %v", err, r.chiamate)
	}
	if _, ok := e.Get(ID); !ok {
		t.Fatal("il nodo deve comparire nel catalogo")
	}
	l := e.List()
	if len(l) != 3 || l[0].ID != "altro@subprocess" || l[1].ID != ID {
		t.Fatalf("List: %d voci, %s %s", len(l), l[0].ID, l[1].ID)
	}
	if e.ChiamateParallele(ID) != 1 {
		t.Fatal("il nodo scrive: una chiamata alla volta")
	}
	if err := e.ValidaConfig(ID, json.RawMessage(`{"fields":["x"]}`)); err == nil {
		t.Fatal("config non valida accettata al salvataggio")
	}
	m := Manifest()
	if len(m.Inputs) != 1 || !m.Inputs[0].Required || m.Category != plugincontract.CategoryInventory {
		t.Fatalf("manifest: %+v", m)
	}
}

func TestEsempiManifest(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw)
		return err
	})
}
