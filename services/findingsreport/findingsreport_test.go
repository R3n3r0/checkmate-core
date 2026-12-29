package findingsreport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/findings"
)

// registroFinto risponde solo per "altro@subprocess".
type registroFinto struct{ chiamate []string }

func (r *registroFinto) Execute(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
	r.chiamate = append(r.chiamate, id)
	return plugincontract.Output{Data: map[string]any{"ok": true}}, nil
}
func (r *registroFinto) ManifestOf(id string) (plugincontract.Manifest, bool) {
	if id == "altro@subprocess" {
		return plugincontract.Manifest{Name: "altro"}, true
	}
	return plugincontract.Manifest{}, false
}
func (r *registroFinto) Get(id string) (pluginhost.Entry, bool) {
	if id == "altro@subprocess" {
		return pluginhost.Entry{ID: id, Name: "altro"}, true
	}
	return pluginhost.Entry{}, false
}
func (r *registroFinto) List() []pluginhost.Entry {
	return []pluginhost.Entry{{ID: "zeta@subprocess"}, {ID: "altro@subprocess"}}
}

var ora = time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)

// sorgenteFinta registra i filtri e risponde con dati preparati.
type sorgenteFinta struct {
	filtri  []findings.Filter
	giorni  int
	eventi  []string
	csv     string
	err     error
	errCSV  error
	finding []dto.FindingDTO
}

func (s *sorgenteFinta) Report(f findings.Filter) (*findings.ReportData, error) {
	s.filtri = append(s.filtri, f)
	if s.err != nil {
		return nil, s.err
	}
	by := map[string]int64{"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
	return &findings.ReportData{
		GeneratedAt: ora, Filter: f, Total: int64(len(s.finding)), Findings: append([]dto.FindingDTO(nil), s.finding...),
		BySeverity: by, AssetsTotal: 1, EndpointsTotal: 1,
		Assets: []dto.AssetSummary{{Asset: "10.0.0.5", Open: int64(len(s.finding)), MaxSeverity: "critical", Criticality: "high"}},
	}, nil
}

func (s *sorgenteFinta) Trend(_ findings.Filter, giorni int) (*dto.FindingTrend, error) {
	s.giorni = giorni
	punto := func(data string, c, h int64) dto.TrendPoint {
		return dto.TrendPoint{Date: data, BySeverity: map[string]int64{"critical": c, "high": h, "medium": 0, "low": 0, "info": 0}, Total: c + h}
	}
	return &dto.FindingTrend{Days: giorni, Points: []dto.TrendPoint{punto("2026-11-23", 0, 3), punto("2026-11-30", 1, 1)}}, nil
}

func (s *sorgenteFinta) Conta(f findings.Filter) (int64, error) {
	if !f.Overdue || f.Status != model.FindingOpen || f.RisoltiDal != nil {
		return 0, fmt.Errorf("conta senza overdue: %+v", f)
	}
	return 1, nil
}

func (s *sorgenteFinta) ContaEventi(_ findings.Filter, tipo model.FindingEventType, da, a time.Time) (int64, error) {
	s.eventi = append(s.eventi, fmt.Sprintf("%s %s %s", tipo, da.Format("01-02"), a.Format("01-02")))
	if tipo == model.FindingEventNew {
		return 4, nil
	}
	return 2, nil
}

func (s *sorgenteFinta) WriteCSV(w io.Writer, _ findings.Filter) error {
	if s.errCSV != nil {
		return s.errCSV
	}
	_, err := io.WriteString(w, s.csv)
	return err
}

func dueFinding() []dto.FindingDTO {
	return []dto.FindingDTO{
		{ID: 1, Asset: "10.0.0.5", Host: "10.0.0.5", Kind: "open-port", Key: "tcp/23", Severity: "critical", Status: model.FindingOpen,
			Title: "Telnet [clicca](https://evil.example) @channel", Port: 23, Protocol: "tcp", FirstSeen: ora.AddDate(0, 0, -9), LastSeen: ora, Overdue: true},
		{ID: 2, Asset: "https://10.0.0.5", Host: "10.0.0.5", Kind: "http-header", Key: "strict-transport-security", Severity: "high", Status: model.FindingOpen,
			Title: "HSTS mancante", FirstSeen: ora.AddDate(0, 0, -1), LastSeen: ora},
	}
}

func nuovo(src Sorgente) *Executor {
	e := New(&registroFinto{})
	e.Findings = src
	e.now = func() time.Time { return ora }
	return e
}

func esegui(t *testing.T, e *Executor, cfg string) plugincontract.Output {
	t.Helper()
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
