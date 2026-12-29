package flow

// Approvazione chiesta dalla policy (docs/DESIGN-POLICY.md §6, passo 7), da
// capo a fondo con services/approvals e un database vero: il nodo non parte
// e il run va WAITING; approvato, alla prosecuzione il nodo parte; rifiutato
// o scaduto, fallisce. Le prosecuzioni si chiamano a mano (Servizio.Prosegui
// resta nil): niente goroutine in background nei test.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// fonteVariabile è una fonte di regole che il test cambia fra un giro e
// l'altro, come lo store dopo una scrittura.
type fonteVariabile struct {
	mu sync.Mutex
	i  *policy.Insieme
}

func (f *fonteVariabile) Insieme(func(string) string) *policy.Insieme {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.i
}

func (f *fonteVariabile) imposta(i *policy.Insieme) {
	f.mu.Lock()
	f.i = i
	f.mu.Unlock()
}

// reteInterna: un'approvazione per i nodi net:private di qualunque team.
var reteInterna = policy.Regola{ID: "db:5", Nome: "rete-interna", Descrizione: "serve il change", Team: "*",
	Origine: policy.OrigineDB, Effetti: []string{"net:private"}, Esito: policy.EsitoApprovazione}

type ambienteAppr struct {
	s     *Service
	c     *catalogoAppr
	db    *gorm.DB
	appr  *approvals.Servizio
	fonte *fonteVariabile
}

func nuovoAmbienteAppr(t *testing.T, regole ...policy.Regola) *ambienteAppr {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "a.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Workflow{}, &model.Node{}, &model.Edge{}, &model.WorkflowRun{}, &model.NodeRun{},
		&model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{},
		&model.PluginState{}, &model.AssetMeta{}, &model.FindingTriageEvent{}, &model.FindingComment{}, &model.Approval{}); err != nil {
		t.Fatal(err)
	}
	c := &catalogoAppr{elementi: []any{"a", "b"}}
	s := NewService(db, c)
	s.engine.MaxParallel = 4
	f := &fonteVariabile{i: policy.Nuovo(regole...)}
	s.UsaPolicy(f)
	appr := approvals.NuovoServizio(approvals.NewStore(db), nil)
	s.UsaApprovazioni(appr)
	return &ambienteAppr{s: s, c: c, db: db, appr: appr, fonte: f}
}

// lanciatoDa è il contesto di un lancio dalla console di anna.
func lanciatoDa(nome string) context.Context {
	return runctx.ConLancio(context.Background(), runctx.Lancio{
		Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: nome, Ruolo: model.RoleOperator}, Origine: policy.OrigineManuale,
		Richiedenti: []identita.Identita{identita.DiPersona("sub-"+nome, nome)}})
}

var (
	// anna decide con l'email in un'altra grafia e senza subject.
	anna = approvals.Decisore{Ruolo: model.RoleOperator, Nome: "anna@example.com", Identita: identita.DiPersona("", "Anna@Example.com")}
	bea  = approvals.Decisore{Ruolo: model.RoleOperator, Nome: "bea@example.com", Identita: identita.DiPersona("sub-bea@example.com", "bea@example.com")}
)

func (a *ambienteAppr) richieste(t *testing.T) []model.Approval {
	t.Helper()
	var out []model.Approval
	if err := a.db.Order("id").Find(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

func (a *ambienteAppr) prosegui(t *testing.T, runID uint) *dto.RunResponse {
	t.Helper()
	r, err := a.s.Prosegui(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// unNodo crea un workflow con un solo scan@t sulla config data.
func (a *ambienteAppr) unNodo(t *testing.T, config string) *dto.WorkflowResponse {
	t.Helper()
	team := "web"
	wf, err := a.s.Create(&dto.WorkflowCreateRequest{Name: "scan", Team: &team,
		Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scansione", PluginID: "scan@t", Config: json.RawMessage(config)}}})
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

// cicloAppr: iter@t → gen@t → scan@t dentro il ciclo, poi raccogli@t
// (collettore); con senzaGen il ciclo ha solo scan@t, con host dagli
// elementi.
func cicloAppr(t *testing.T, a *ambienteAppr, senzaGen bool) *dto.WorkflowResponse {
	t.Helper()
	team := "web"
	req := &dto.WorkflowCreateRequest{Name: "ciclo", Team: &team,
		Nodes: []dto.NodeCreateDTO{
			{Key: "i", Name: "iter", PluginID: "iter@t"},
			{Key: "g", Name: "gen", PluginID: "gen@t"},
			{Key: "s", Name: "scansione", PluginID: "scan@t"},
			{Key: "r", Name: "raccogli", PluginID: "raccogli@t"},
		},
		Edges: []dto.EdgeCreateDTO{
			{FromKey: "i", FromPort: "out", ToKey: "g", ToPort: "in"},
			{FromKey: "g", FromPort: "out", ToKey: "s", ToPort: "in"},
			{FromKey: "s", FromPort: "out", ToKey: "r", ToPort: "in"},
		},
	}
	if senzaGen {
		req.Nodes = append(req.Nodes[:1], req.Nodes[2:]...)
		req.Edges = []dto.EdgeCreateDTO{
			{FromKey: "i", FromPort: "out", ToKey: "s", ToPort: "in"},
			{FromKey: "s", FromPort: "out", ToKey: "r", ToPort: "in"},
		}
	}
	wf, err := a.s.Create(req)
	if err != nil {
		t.Fatal(err)
	}
	return wf
}

func nodoDi(wf *dto.WorkflowResponse, nome string) uint {
	for _, n := range wf.Nodes {
		if n.Name == nome {
			return n.ID
		}
	}
	return 0
}
