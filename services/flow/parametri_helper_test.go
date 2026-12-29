package flow

import (
	"context"
	"encoding/json"
	"path/filepath"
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

// catalogoParametri ha eco@so: un finding per host della config (target e
// hosts), lo stato che conta i run del suo ambito e una porta di scoperta.
type catalogoParametri struct {
	mu     sync.Mutex
	config []string
}

func (c *catalogoParametri) Get(id string) (pluginhost.Entry, bool) {
	if id != "eco@so" {
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: "eco", Manifest: plugincontract.Manifest{Name: "eco", State: true,
		Outputs: []plugincontract.Port{
			{Name: "out", Type: plugincontract.TypeAny},
			{Name: "trovati", Type: plugincontract.TypeAny, Discovery: true},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings},
		}}}, true
}

func (c *catalogoParametri) Execute(_ context.Context, _ string, in plugincontract.Input) (plugincontract.Output, error) {
	c.mu.Lock()
	c.config = append(c.config, string(in.Config))
	c.mu.Unlock()
	var cfg struct {
		Target  string   `json:"target"`
		Hosts   []string `json:"hosts"`
		Assenti bool     `json:"assenti"`
	}
	if err := json.Unmarshal(in.Config, &cfg); err != nil {
		return plugincontract.Output{}, err
	}
	var st struct{ N int }
	if len(in.State) > 0 {
		_ = json.Unmarshal(in.State, &st)
	}
	st.N++
	b, _ := json.Marshal(st)
	var fs []any
	if !cfg.Assenti {
		fs = append(fs, map[string]any{"asset": "https://" + cfg.Target + "/", "kind": "prova", "key": "k", "severity": "low", "title": "prova"})
	}
	trovati := []any{map[string]any{"name": "www." + cfg.Target}}
	for _, h := range cfg.Hosts {
		trovati = append(trovati, h)
	}
	return plugincontract.Output{Data: map[string]any{"out": st.N, "trovati": trovati, plugincontract.FindingsPort: fs}, State: b}, nil
}

func servizioParametri(t *testing.T) (*Service, *catalogoParametri, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "p.db")+"?_busy_timeout=10000&_journal_mode=WAL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{}, &model.NodeRun{},
		&model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{}, &model.PluginState{}, &model.AssetMeta{},
		&model.FindingTriageEvent{}, &model.FindingComment{}, &model.Relation{}); err != nil {
		t.Fatal(err)
	}
	c := &catalogoParametri{}
	s := NewService(db, c)
	s.engine.MaxParallel = 1
	return s, c, db
}

func workflowParametrico(t *testing.T, s *Service) *dto.WorkflowResponse {
	t.Helper()
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "web esterno",
		Params: []dto.WorkflowParam{
			{Name: "domain", Type: ParamString, Required: true},
			{Name: "extra", Type: ParamList},
			{Name: "assenti", Type: ParamString},
		},
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "Eco", PluginID: "eco@so",
			Config: json.RawMessage(`{"target":"{{params.domain}}","hosts":"{{params.extra}}","assenti":"{{params.assenti}}"}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func aperti(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	var fs []model.Finding
	if err := db.Find(&fs).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range fs {
		out[f.Host] = string(f.Status)
	}
	return out
}
