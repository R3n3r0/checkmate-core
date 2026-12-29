package findings

import (
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestTrend ricostruisce gli aperti giorno per giorno da first_seen e
// resolved_at, su SQLite, con i filtri e i limiti.
func TestTrend(t *testing.T) {
	s, db := newStore(t)
	ora := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return ora }
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityHigh, "http"),
		finding("10.0.0.2", "tcp/22", plugincontract.SeverityLow, "ssh"),
		finding("10.0.0.3", "tcp/21", plugincontract.SeverityHigh, "ftp"),
	))
	giorno := func(d int, h int) time.Time { return time.Date(2026, 11, 26-d, h, 0, 0, 0, time.UTC) }
	imposta := func(key string, visto time.Time, risolto *time.Time) {
		t.Helper()
		st := model.FindingOpen
		if risolto != nil {
			st = model.FindingResolved
		}
		if err := db.Model(&model.Finding{}).Where("finding_key = ?", key).
			Updates(map[string]any{"first_seen": visto, "resolved_at": risolto, "status": st}).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := giorno(2, 12)
	imposta("tcp/23", giorno(10, 8), nil) // aperto da prima della finestra
	imposta("tcp/80", giorno(3, 8), &r)   // aperto il 23, risolto il 24 a mezzogiorno
	imposta("tcp/22", giorno(0, 9), nil)  // visto stamattina
	vecchio := giorno(20, 0)
	imposta("tcp/21", giorno(30, 0), &vecchio) // risolto prima della finestra

	tr, err := s.Trend(Filter{}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Days != 5 || len(tr.Points) != 6 || tr.Points[0].Date != "2026-11-21" || tr.Points[5].Date != "2026-11-26" {
		t.Fatalf("giorni: %+v", tr)
	}
	totali := []int64{1, 1, 2, 1, 1, 2}
	for i, p := range tr.Points {
		if p.Total != totali[i] {
			t.Errorf("%s: %d aperti, attesi %d (%v)", p.Date, p.Total, totali[i], p.BySeverity)
		}
	}
	if tr.Points[2].BySeverity["high"] != 1 || tr.Points[3].BySeverity["high"] != 0 {
		t.Fatalf("il risolto il 24 conta il 23 e non il 24: %+v", tr.Points)
	}
	if tr.Points[5].BySeverity["low"] != 1 || tr.Points[4].BySeverity["low"] != 0 {
		t.Fatalf("visto oggi: conta solo oggi: %+v", tr.Points)
	}
	if tr.Approximation == "" {
		t.Fatal("manca la nota sull'approssimazione")
	}

	// I filtri della lista valgono, lo stato no.
	tr, err = s.Trend(Filter{Status: model.FindingResolved, MinSeverity: plugincontract.SeverityHigh, Hosts: []string{"10.0.0.1"}}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Points[2].Total != 2 || tr.Points[5].Total != 1 {
		t.Fatalf("filtrato: %+v", tr.Points)
	}

	// Limiti: almeno un giorno, al massimo MaxTrendDays.
	if tr, _ = s.Trend(Filter{}, 0); len(tr.Points) != 2 {
		t.Fatalf("giorni 0: %d punti", len(tr.Points))
	}
	if tr, _ = s.Trend(Filter{}, 9999); tr.Days != MaxTrendDays || len(tr.Points) != MaxTrendDays+1 {
		t.Fatalf("giorni oltre il massimo: %d", tr.Days)
	}
}

// TestFiltroRisoltiDalEMultipli: aperti più i risolti recenti, più workflow
// e più host insieme.
func TestFiltroRisoltiDalEMultipli(t *testing.T) {
	s, db := newStore(t)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.2", "tcp/80", plugincontract.SeverityHigh, "http"),
		finding("10.0.0.3", "tcp/22", plugincontract.SeverityLow, "ssh"),
	))
	ora := s.now()
	recente, vecchio := ora.AddDate(0, 0, -2), ora.AddDate(0, 0, -40)
	db.Model(&model.Finding{}).Where("finding_key = ?", "tcp/80").Updates(map[string]any{"status": model.FindingResolved, "resolved_at": recente})
	db.Model(&model.Finding{}).Where("finding_key = ?", "tcp/22").Updates(map[string]any{"status": model.FindingResolved, "resolved_at": vecchio})

	dal := ora.AddDate(0, 0, -7)
	conta := func(f Filter) int64 {
		t.Helper()
		n, err := s.Conta(f)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := conta(Filter{Status: model.FindingOpen}); n != 1 {
		t.Fatalf("aperti: %d", n)
	}
	if n := conta(Filter{Status: model.FindingOpen, RisoltiDal: &dal}); n != 2 {
		t.Fatalf("aperti più risolti da 7 giorni: %d", n)
	}
	if n := conta(Filter{Status: "", RisoltiDal: &dal}); n != 3 {
		t.Fatalf("con tutti gli stati RisoltiDal non conta: %d", n)
	}
	if n := conta(Filter{Hosts: []string{"10.0.0.1", "10.0.0.3"}}); n != 2 {
		t.Fatalf("due host: %d", n)
	}
	if n := conta(Filter{WorkflowIDs: []uint{1, 2}}); n != 3 {
		t.Fatalf("workflow 1 e 2: %d", n)
	}
	if n := conta(Filter{WorkflowIDs: []uint{2}}); n != 0 {
		t.Fatalf("workflow 2: %d", n)
	}
	n, err := s.ContaEventi(Filter{Hosts: []string{"10.0.0.1"}}, model.FindingEventNew, ora.Add(-24*time.Hour), ora.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("eventi new dell'host: %d %v", n, err)
	}
}
