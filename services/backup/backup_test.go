package backup

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// nuovoDB apre un database SQLite vuoto in una directory temporanea.
func nuovoDB(t *testing.T, nome string) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), nome)), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	t.Cleanup(func() {
		if s, err := db.DB(); err == nil {
			s.Close()
		}
	})
	return db
}

// popola riempie ogni tabella con dati che mettono alla prova il formato:
// booleani a false con default true, puntatori nil e non, righe cancellate
// in modo logico, chiave primaria testuale.
func popola(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, Migrate(db))
	ora := time.Date(2026, 11, 20, 10, 30, 15, 123456789, time.UTC)
	svc := model.Service{Name: "SSH", Regex: `(?i)^SSH-\d`}
	require.NoError(t, db.Create(&svc).Error)
	h := model.Host{IP: "10.0.0.1", Alias: "web"}
	require.NoError(t, db.Create(&h).Error)
	cancellato := model.Host{IP: "10.0.0.2", Alias: "vecchio"}
	require.NoError(t, db.Create(&cancellato).Error)
	require.NoError(t, db.Delete(&cancellato).Error)
	require.NoError(t, db.Create(&model.PortEnable{Port: 22, HostID: h.ID, ServiceID: &svc.ID}).Error)
	require.NoError(t, db.Create(&model.PortEnable{Port: 80, HostID: h.ID}).Error)

	wf := model.Workflow{Name: "porte", Nodes: []model.Node{
		{Name: "scan", PluginID: "port-scan@subprocess", Config: `{"host":"10.0.0.1"}`, PosX: 10, PosY: 20},
		{Name: "rep", PluginID: "port-report@subprocess"},
	}}
	require.NoError(t, db.Create(&wf).Error)
	// Enabled ha default:true: il ripristino deve tenere il false.
	require.NoError(t, db.Model(&wf).Update("enabled", false).Error)
	require.NoError(t, db.Create(&model.Edge{WorkflowID: wf.ID, FromNodeID: wf.Nodes[0].ID, FromPort: "open_ports",
		ToNodeID: wf.Nodes[1].ID, ToPort: "open_ports"}).Error)
	// Chi ha creato il trigger torna con il ripristino: ne risponde ancora.
	tr := model.Trigger{WorkflowID: wf.ID, Type: model.TriggerCron, CronExpr: "@every 1h", CreatedBy: "persona:sub=s%3B1;email=anna@example.com"}
	require.NoError(t, db.Create(&tr).Error)
	require.NoError(t, db.Model(&tr).Update("enabled", false).Error)
	// Lo stato persistente di un nodo: un JSON del plugin, con accenti.
	require.NoError(t, db.Create(&model.PluginState{WorkflowID: wf.ID, NodeID: wf.Nodes[0].ID, PluginID: "port-scan@subprocess",
		State: `{"cursore":"città","n":3}`, Size: 26}).Error)
	require.NoError(t, db.Create(&model.InstalledPlugin{EntryID: "x@subprocess", Name: "x", Runtime: "subprocess",
		Trust: model.TrustUntrusted, Path: "/srv/plugins/x", APIVersion: 1, ManifestJSON: `{"name":"x"}`}).Error)

	run := model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunFailed, Error: "boom", GraphHash: "abc",
		Lancio: `{"tipo":"persona","nome":"anna","team":"rosso","per_team":true,"origine":"manuale"}`}
	require.NoError(t, db.Create(&run).Error)
	ripresa := model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunSuccess, ResumedFrom: &run.ID}
	require.NoError(t, db.Create(&ripresa).Error)
	require.NoError(t, db.Create(&model.NodeRun{RunID: run.ID, NodeID: wf.Nodes[0].ID, Status: model.RunSuccess,
		Output: `{"data":{"open_ports":[22]}}`, DurataMs: 1500, Iterazione: "1.2", CicloCompleto: true}).Error)

	risolto := ora.Add(time.Hour)
	f := model.Finding{Fingerprint: strings.Repeat("a", 64), WorkflowID: wf.ID, Asset: "10.0.0.1", Host: "10.0.0.1",
		Kind: "open-port", Key: "22/tcp", Severity: "high", SeverityRank: 3, Title: "SSH «esposto»", Detail: "riga\nnuova",
		Port: 22, Protocol: "tcp", Evidence: `{"banner":"SSH-2.0"}`, References: `["https://example.org"]`,
		Status: model.FindingResolved, FirstSeen: ora, LastSeen: ora, ResolvedAt: &risolto, LastRunID: run.ID, NodeID: wf.Nodes[0].ID,
		TriageState: model.TriageAcceptedRisk, TriageReason: "rete «isolata»", TriageExpiresAt: &risolto, Assignee: "team-rete",
		TriageUpdatedAt: &ora, TriageUpdatedBy: "a@example.org"}
	require.NoError(t, db.Create(&f).Error)
	require.NoError(t, db.Create(&model.FindingEvent{FindingID: f.ID, WorkflowID: wf.ID, RunID: run.ID,
		Type: model.FindingEventNew, Severity: "high", Asset: "10.0.0.1", Title: f.Title, CreatedAt: ora}).Error)
	require.NoError(t, db.Create(&model.FindingTriageEvent{FindingID: f.ID, WorkflowID: wf.ID, FromState: model.TriageNone,
		ToState: model.TriageAcceptedRisk, ToAssignee: "team-rete", Reason: "rete «isolata»", ExpiresAt: &risolto,
		Actor: "a@example.org", Cause: model.TriageCauseUser, CreatedAt: ora}).Error)
	require.NoError(t, db.Create(&model.FindingComment{FindingID: f.ID, WorkflowID: wf.ID, Author: "a@example.org",
		Text: "verificato\ncon il team", CreatedAt: ora}).Error)

	u := model.User{Issuer: "https://idp", Subject: "s1", Email: "a@example.org", Role: model.RoleAdmin, LastLogin: ora}
	require.NoError(t, db.Create(&u).Error)
	require.NoError(t, db.Create(&model.Session{TokenHash: strings.Repeat("b", 64), UserID: u.ID, Subject: "s1",
		Role: model.RoleAdmin, CreatedAt: ora, ExpiresAt: ora.Add(time.Hour), LastSeen: ora}).Error)
	require.NoError(t, db.Create(&model.PolicyRule{Name: "niente invasivi", Description: "«produzione»", Team: "*",
		ExceptTeams: "rete", Effects: "intrusive", Origins: "agente,api", Outcome: "nega", Enabled: false,
		CreatedBy: "a@example.org", UpdatedBy: "a@example.org", CreatedAt: ora, UpdatedAt: ora}).Error)
	require.NoError(t, db.Create(&model.PolicyRule{Name: "ambito rete", Team: "rete", Outcome: "consenti", Enabled: true,
		Targets: "*.rete.example,10.20.0.0/16", CreatedAt: ora, UpdatedAt: ora}).Error)
	require.NoError(t, db.Create(&model.PolicyTargetMode{Team: "*", Mode: "registra", UpdatedBy: "a@example.org", UpdatedAt: ora}).Error)
	require.NoError(t, db.Create(&model.Setting{Name: "llm", Value: `{"api_key_enc":"v1:cifrato"}`, UpdatedBy: "admin-token"}).Error)
	require.NoError(t, db.Create(&model.AuditEvent{At: ora, Method: "POST", Path: "/api/workflows", Status: 201, Role: "admin"}).Error)
}
