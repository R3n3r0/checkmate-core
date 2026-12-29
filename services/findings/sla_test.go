package findings

import (
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// invecchia sposta indietro first_seen di un finding.
func invecchia(t *testing.T, s *Store, key string, giorni int) {
	t.Helper()
	ora := s.now()
	if err := s.db.Model(&model.Finding{}).Where("finding_key = ?", key).
		Update("first_seen", ora.AddDate(0, 0, -giorni)).Error; err != nil {
		t.Fatal(err)
	}
}

func TestSLAScadenza(t *testing.T) {
	p := DefaultSLA()
	if err := p.Valida(); err != nil {
		t.Fatal(err)
	}
	visto := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	if d := p.Scadenza("cve", "critical", visto); d == nil || !d.Equal(visto.AddDate(0, 0, 7)) {
		t.Fatalf("critical: %v", d)
	}
	if d := p.Scadenza("cve", "LOW", visto); d == nil || !d.Equal(visto.AddDate(0, 0, 180)) {
		t.Fatalf("low: %v", d)
	}
	if p.Scadenza("subdomain", "info", visto) != nil {
		t.Fatal("info senza scadenza per default")
	}
	if p.Scadenza(KindSLA, "critical", visto) != nil {
		t.Fatal("un ritardo non ha scadenza")
	}
	for _, bad := range []SLA{{Critical: -1}, {High: MaxGiorniSLA + 1}} {
		if bad.Valida() == nil {
			t.Fatalf("%+v accettata", bad)
		}
	}
}

func TestSLAListaFiltroERiepilogo(t *testing.T) {
	s, _ := newStore(t)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "telnet"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityHigh, "http"),
		finding("10.0.0.2", "tcp/22", plugincontract.SeverityLow, "ssh"),
		finding("10.0.0.3", "tcp/53", plugincontract.SeverityInfo, "dns"),
		plugincontract.Finding{Asset: "10.0.0.1", Kind: KindSLA, Key: "abc", Severity: plugincontract.SeverityCritical, Title: "ritardo"},
	))
	invecchia(t, s, "tcp/23", 8)  // critical oltre 7 giorni: in ritardo
	invecchia(t, s, "tcp/80", 29) // high entro 30: no
	invecchia(t, s, "tcp/22", 400)
	invecchia(t, s, "tcp/53", 4000) // info: nessuna scadenza
	invecchia(t, s, "abc", 400)     // i ritardi non scadono

	all, err := s.List(Filter{Status: model.FindingOpen, Page: 1, Size: 50})
	if err != nil {
		t.Fatal(err)
	}
	stato := map[string]bool{}
	for _, f := range all.Items {
		stato[f.Key] = f.Overdue
		switch f.Key {
		case "tcp/53", "abc":
			if f.DueAt != nil {
				t.Errorf("%s: due_at %v, atteso nil", f.Key, f.DueAt)
			}
		default:
			if f.DueAt == nil {
				t.Errorf("%s: due_at mancante", f.Key)
			}
		}
	}
	if !stato["tcp/23"] || stato["tcp/80"] || !stato["tcp/22"] || stato["tcp/53"] || stato["abc"] {
		t.Fatalf("overdue: %v", stato)
	}

	page, err := s.List(Filter{Status: model.FindingOpen, Overdue: true, Page: 1, Size: 50})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 2 || page.Items[0].Key != "tcp/23" || page.Items[1].Key != "tcp/22" {
		t.Fatalf("filtro overdue: %+v", page)
	}
	if n, err := s.CountOverdue(); err != nil || n != 2 {
		t.Fatalf("CountOverdue: %d %v", n, err)
	}
	sum, err := s.Summary(0)
	if err != nil || sum.OverdueTotal != 2 {
		t.Fatalf("riepilogo: %+v %v", sum, err)
	}
	// Anche i raggruppamenti per host rispettano il filtro.
	hosts, err := s.Hosts(Filter{Status: model.FindingOpen, Overdue: true, Page: 1, Size: 50})
	if err != nil || hosts.Total != 2 {
		t.Fatalf("host in ritardo: %+v %v", hosts, err)
	}

	// Una politica più larga: nessun ritardo; tutte a zero: nessuno.
	s.SetSLA(func() SLA { return SLA{Critical: 30, High: 30, Medium: 90, Low: 500} })
	if n, _ := s.CountOverdue(); n != 0 {
		t.Fatalf("con la politica larga: %d", n)
	}
	s.SetSLA(func() SLA { return SLA{} })
	if page, _ := s.List(Filter{Overdue: true, Page: 1, Size: 50}); page.Total != 0 {
		t.Fatalf("senza scadenze: %d", page.Total)
	}
	s.SetSLA(nil)

	// Scaduti: dal più grave, con il segnale di troncamento.
	sc, altri, err := s.Scaduti(Filter{}, 1)
	if err != nil || len(sc) != 1 || !altri || sc[0].Key != "tcp/23" || !sc[0].Overdue {
		t.Fatalf("Scaduti(1): %+v %v %v", sc, altri, err)
	}
	sc, altri, err = s.Scaduti(Filter{MinSeverity: plugincontract.SeverityHigh}, 10)
	if err != nil || len(sc) != 1 || altri {
		t.Fatalf("Scaduti(high): %+v %v %v", sc, altri, err)
	}
	// Con i metadati dell'host, che il nodo sla-breaches mette sui ritardi.
	if err := s.db.Create(&model.AssetMeta{Host: sc[0].Host, Owner: "team-web", Tags: ",dmz,", Criticality: "high", CriticalityRank: 3}).Error; err != nil {
		t.Fatal(err)
	}
	sc, _, err = s.Scaduti(Filter{MinSeverity: plugincontract.SeverityHigh}, 10)
	if err != nil || sc[0].Owner != "team-web" || sc[0].Criticality != "high" || len(sc[0].Tags) != 1 {
		t.Fatalf("Scaduti con metadati: %+v %v", sc, err)
	}

	// Un finding risolto non è in ritardo, anche se vecchio: il run 2 vede
	// solo tcp/22 e risolve gli altri.
	record(t, s, 2, model.RunSuccess, out(finding("10.0.0.2", "tcp/22", plugincontract.SeverityLow, "ssh")))
	if n, _ := s.CountOverdue(); n != 1 {
		t.Fatalf("dopo la risoluzione: %d", n)
	}
	det, err := s.Get(byKey(t, s.db, "tcp/23").ID)
	if err != nil || det.Status != model.FindingResolved || det.Overdue || det.DueAt == nil {
		t.Fatalf("dettaglio del risolto: %+v %v", det, err)
	}
}

func TestParseFilterOverdue(t *testing.T) {
	for v, atteso := range map[string]bool{"": false, "false": false, "0": false, "true": true, "1": true, "TRUE": true} {
		f, err := ParseFilter(func(k string) string {
			if k == "overdue" {
				return v
			}
			return ""
		})
		if err != nil || f.Overdue != atteso {
			t.Errorf("overdue=%q: %v %v", v, f.Overdue, err)
		}
	}
	if _, err := ParseFilter(func(k string) string {
		if k == "overdue" {
			return "forse"
		}
		return ""
	}); err == nil {
		t.Fatal("overdue=forse accettato")
	}
}
