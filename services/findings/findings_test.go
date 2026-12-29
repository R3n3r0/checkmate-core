package findings

import (
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// newStore apre un database SQLite tutto suo per il test, con un orologio
// che avanza di un minuto a ogni chiamata.
func newStore(t *testing.T) (*Store, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "f.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Finding{}, &model.FindingEvent{}, &model.WorkflowRun{},
		&model.Workflow{}, &model.Host{}, &model.AssetMeta{}, &model.FindingTriageEvent{}, &model.FindingComment{}); err != nil {
		t.Fatal(err)
	}
	s := NewStore(db)
	clock := time.Now().UTC().Add(-time.Hour)
	s.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	return s, db
}

// out costruisce l'uscita di un nodo con i finding indicati.
func out(fs ...plugincontract.Finding) plugincontract.Output {
	return plugincontract.Output{Data: map[string]any{"findings": plugincontract.FindingsData(fs)}}
}

func finding(asset, key string, sev plugincontract.Severity, title string) plugincontract.Finding {
	return plugincontract.Finding{Asset: asset, Kind: "open-port", Key: key, Severity: sev, Title: title}
}

func record(t *testing.T, s *Store, runID uint, status model.RunStatus, outs ...plugincontract.Output) RunStats {
	t.Helper()
	st, err := s.RecordRun(runID, 1, status, outs)
	if err != nil {
		t.Fatalf("run %d: %v", runID, err)
	}
	return st
}

func byKey(t *testing.T, db *gorm.DB, key string) model.Finding {
	t.Helper()
	var f model.Finding
	if err := db.Where("finding_key = ?", key).First(&f).Error; err != nil {
		t.Fatalf("finding %q: %v", key, err)
	}
	return f
}

func eventTypes(t *testing.T, db *gorm.DB, findingID uint) []model.FindingEventType {
	t.Helper()
	var evs []model.FindingEvent
	db.Where("finding_id = ?", findingID).Order("id").Find(&evs)
	out := make([]model.FindingEventType, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.Type)
	}
	return out
}

func equalTypes(a []model.FindingEventType, b ...model.FindingEventType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestLifecycle percorre la vita di un finding: nuovo, cambiato, risolto da
// un run riuscito, NON risolto da un run fallito, riaperto.
func TestLifecycle(t *testing.T) {
	s, db := newStore(t)
	ssh := finding("10.0.0.1", "tcp/22", plugincontract.SeverityLow, "SSH esposto")
	web := finding("10.0.0.1", "tcp/80", plugincontract.SeverityInfo, "HTTP esposto")

	// Run 1: entrambi nuovi.
	st := record(t, s, 1, model.RunSuccess, out(ssh, web))
	if st.New != 2 {
		t.Fatalf("run 1: nuovi %d, attesi 2", st.New)
	}
	f := byKey(t, db, "tcp/22")
	if f.Status != model.FindingOpen || f.LastRunID != 1 || f.Fingerprint != ssh.Fingerprint() {
		t.Fatalf("run 1: finding %+v", f)
	}
	firstSeen := f.FirstSeen

	// Run 2: la gravità di ssh cambia; web identico, nessun evento.
	ssh.Severity = plugincontract.SeverityHigh
	st = record(t, s, 2, model.RunSuccess, out(ssh, web))
	if st.Changed != 1 || st.New != 0 {
		t.Fatalf("run 2: %+v", st)
	}
	f = byKey(t, db, "tcp/22")
	if f.Severity != "high" || f.SeverityRank != 3 || !f.FirstSeen.Equal(firstSeen) || f.LastRunID != 2 {
		t.Fatalf("run 2: finding %+v", f)
	}
	if got := eventTypes(t, db, byKey(t, db, "tcp/80").ID); !equalTypes(got, model.FindingEventNew) {
		t.Fatalf("un finding invariato non deve generare eventi: %v", got)
	}

	// Run 3 fallito senza ssh: non deve risolvere niente.
	st = record(t, s, 3, model.RunFailed, out(web))
	if st.Resolved != 0 {
		t.Fatalf("un run fallito ha risolto %d finding", st.Resolved)
	}
	if f = byKey(t, db, "tcp/22"); f.Status != model.FindingOpen {
		t.Fatal("un run fallito non deve risolvere")
	}

	// Run 4 riuscito senza ssh: risolto.
	st = record(t, s, 4, model.RunSuccess, out(web))
	if st.Resolved != 1 {
		t.Fatalf("run 4: risolti %d, atteso 1", st.Resolved)
	}
	f = byKey(t, db, "tcp/22")
	if f.Status != model.FindingResolved || f.ResolvedAt == nil || f.LastRunID != 2 {
		t.Fatalf("run 4: finding %+v", f)
	}

	// Run 5: ssh ricompare, riaperto.
	st = record(t, s, 5, model.RunSuccess, out(ssh, web))
	if st.Reopened != 1 || st.New != 0 {
		t.Fatalf("run 5: %+v", st)
	}
	f = byKey(t, db, "tcp/22")
	if f.Status != model.FindingOpen || f.ResolvedAt != nil || f.LastRunID != 5 {
		t.Fatalf("run 5: finding %+v", f)
	}
	want := []model.FindingEventType{model.FindingEventNew, model.FindingEventChanged,
		model.FindingEventResolved, model.FindingEventReopened}
	if got := eventTypes(t, db, f.ID); !equalTypes(got, want...) {
		t.Fatalf("storia %v, attesa %v", got, want)
	}

	// Il dettaglio riporta la storia dal più recente.
	d, err := s.Get(f.ID)
	if err != nil || len(d.Events) != 4 || d.Events[0].Type != model.FindingEventReopened {
		t.Fatalf("Get: %+v %v", d, err)
	}
	if d.Events[0].RunID != 5 || d.Events[0].WorkflowID != 1 {
		t.Fatalf("evento senza run o workflow: %+v", d.Events[0])
	}
}
