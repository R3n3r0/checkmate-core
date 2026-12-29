package slabreach

import (
	"context"
	"encoding/json"
	"strings"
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

// sorgenteFinta registra il filtro e ritorna i finding preparati.
type sorgenteFinta struct {
	filtro findings.Filter
	limite int
	righe  []dto.FindingDTO
	altri  bool
	err    error
}

func (s *sorgenteFinta) Scaduti(f findings.Filter, limite int) ([]dto.FindingDTO, bool, error) {
	s.filtro, s.limite = f, limite
	return s.righe, s.altri, s.err
}
func (s *sorgenteFinta) PoliticaSLA() findings.SLA { return findings.DefaultSLA() }

var ora = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

func scaduto(id uint, sev, kind, key string, giorni int) dto.FindingDTO {
	visto := ora.AddDate(0, 0, -giorni)
	d := dto.FindingDTO{ID: id, Fingerprint: strings.Repeat(string(rune('a'+id)), 32), WorkflowID: 2,
		Asset: "10.0.0.5", Kind: kind, Key: key, Severity: sev, Title: "Telnet esposto",
		Port: 23, Protocol: "tcp", Status: model.FindingOpen, FirstSeen: visto,
		References: []string{"https://example.org/1", "https://example.org/2"}}
	d.DueAt = findings.DefaultSLA().Scadenza(kind, sev, visto)
	d.Overdue = true
	return d
}

func esegui(t *testing.T, e *Executor, cfg string) plugincontract.Output {
	t.Helper()
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
