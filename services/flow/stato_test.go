package flow

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// catalogoStato è un catalogo finto con i plugin che servono ai test dello
// stato e di asset_meta.
type catalogoStato struct {
	mu sync.Mutex
	// ingressi ricevuti, per plugin.
	visti map[string][]plugincontract.Input
	// approvato: gate@so emette approved invece di chiedere l'attesa.
	approvato bool
}

var porteAny = []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}}

func (c *catalogoStato) manifest(id string) (plugincontract.Manifest, bool) {
	out := []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny}}
	switch id {
	case "contatore@so", "grosso@so", "cancella@so":
		return plugincontract.Manifest{Name: strings.TrimSuffix(id, "@so"), Inputs: porteAny, Outputs: out, State: true}, true
	case "abusivo@so", "sorgente@so", "iter@so", "cieco@so":
		return plugincontract.Manifest{Name: strings.TrimSuffix(id, "@so"), Inputs: porteAny, Outputs: out}, true
	case "gate@so":
		return plugincontract.Manifest{Name: "gate", Inputs: porteAny,
			Outputs: []plugincontract.Port{{Name: "pending", Type: plugincontract.TypeAny}, {Name: "approved", Type: plugincontract.TypeAny}}}, true
	case "meta@so":
		return plugincontract.Manifest{Name: "meta", Inputs: porteAny, Outputs: out,
			Context: []string{plugincontract.ContextAssetMeta, "contesto-futuro"}}, true
	case "ticket@so":
		return plugincontract.Manifest{Name: "ticket", Inputs: porteAny, Outputs: out,
			Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectWritesExternal}}, true
	case "grezzo@so", "nativo@so":
		return plugincontract.Manifest{Name: strings.TrimSuffix(id, "@so"), Inputs: porteAny, Outputs: out, RawNetwork: id == "grezzo@so",
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`)}, true
	case "schema@so":
		return plugincontract.Manifest{Name: "schema", Inputs: porteAny, Outputs: out,
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"opts":{"type":"object","properties":{"target":{"type":"string"}}}}}`)}, true
	}
	return plugincontract.Manifest{}, false
}

func (c *catalogoStato) Get(id string) (pluginhost.Entry, bool) {
	m, ok := c.manifest(id)
	// nativo@so fa come un .so: non applica gli ambiti.
	return pluginhost.Entry{ID: id, Name: m.Name, Manifest: m, SenzaAmbiti: id == "nativo@so"}, ok
}

func (c *catalogoStato) Execute(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	c.mu.Lock()
	if c.visti == nil {
		c.visti = map[string][]plugincontract.Input{}
	}
	c.visti[id] = append(c.visti[id], in)
	approvato := c.approvato
	c.mu.Unlock()
	switch id {
	case "contatore@so":
		var st struct{ N int }
		if len(in.State) > 0 {
			if err := json.Unmarshal(in.State, &st); err != nil {
				return plugincontract.Output{}, err
			}
		}
		st.N++
		b, _ := json.Marshal(st)
		return plugincontract.Output{Data: map[string]any{"out": st.N}, State: b}, nil
	case "grosso@so":
		return plugincontract.Output{Data: map[string]any{"out": 1}, State: json.RawMessage(`"` + strings.Repeat("x", plugincontract.MaxStateBytes) + `"`)}, nil
	case "cancella@so":
		return plugincontract.Output{Data: map[string]any{"out": 1}, State: json.RawMessage(`null`)}, nil
	case "abusivo@so":
		return plugincontract.Output{Data: map[string]any{"out": 1}, State: json.RawMessage(`{"x":1}`)}, nil
	case "sorgente@so":
		return plugincontract.Output{Data: map[string]any{"out": []any{
			map[string]any{"asset": "http://10.0.0.5:8080/login", "kind": "x"},
			map[string]any{"host": "Web.Example.com"},
			"senza-meta.example.com",
		}}}, nil
	case "gate@so":
		if !approvato {
			return plugincontract.Output{Data: map[string]any{"pending": map[string]any{"title": "Approvazione richiesta"}}}, attesaProva{}
		}
		return plugincontract.Output{Data: map[string]any{"approved": "ok"}}, nil
	case "iter@so":
		return plugincontract.Output{Items: []any{"a", "b"}, ItemsPort: "out"}, nil
	case "meta@so", "cieco@so":
		return plugincontract.Output{Data: map[string]any{"out": len(in.AssetMeta)}}, nil
	case "schema@so", "ticket@so", "grezzo@so", "nativo@so":
		return plugincontract.Output{Data: map[string]any{"out": 1}}, nil
	}
	return plugincontract.Output{}, fmt.Errorf("plugin %s sconosciuto", id)
}

func servizioStato(t *testing.T) (*Service, *catalogoStato, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "s.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{}, &model.NodeRun{},
		&model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{}, &model.PluginState{}, &model.AssetMeta{},
		&model.FindingTriageEvent{}, &model.FindingComment{}); err != nil {
		t.Fatal(err)
	}
	c := &catalogoStato{}
	s := NewService(db, c)
	s.engine.MaxParallel = 1
	return s, c, db
}

// catena crea un workflow con i plugin indicati in fila (out → in).
func catena(t *testing.T, s *Service, plugin ...string) *dto.WorkflowResponse {
	t.Helper()
	req := &dto.WorkflowCreateRequest{Name: "stato"}
	for i, p := range plugin {
		k := fmt.Sprint("n", i)
		req.Nodes = append(req.Nodes, dto.NodeCreateDTO{Key: k, Name: k, PluginID: p})
		if i > 0 {
			req.Edges = append(req.Edges, dto.EdgeCreateDTO{FromKey: fmt.Sprint("n", i-1), FromPort: "out", ToKey: k, ToPort: "in"})
		}
	}
	wf, err := s.Create(req)
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func esitoNodo(t *testing.T, r *dto.RunResponse, nodo uint) dto.NodeRunResponse {
	t.Helper()
	for _, nr := range r.NodeRuns {
		if nr.NodeID == nodo {
			return nr
		}
	}
	t.Fatalf("nodo %d assente dal run", nodo)
	return dto.NodeRunResponse{}
}
