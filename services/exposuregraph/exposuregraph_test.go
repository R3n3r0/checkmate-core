package exposuregraph

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/accesso"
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

// sorgenteFinta applica ai finding preparati i filtri che il nodo usa
// (stato del triage e workflow) e registra i filtri ricevuti.
type sorgenteFinta struct {
	righe   []dto.FindingDTO
	meta    map[string]model.AssetMeta
	filtri  []findings.Filter
	limiti  []int
	err     error
	errMeta error
}

func (s *sorgenteFinta) Each(f findings.Filter, limit int, fn func(dto.FindingDTO) error) error {
	s.filtri, s.limiti = append(s.filtri, f), append(s.limiti, limit)
	if s.err != nil {
		return s.err
	}
	n := 0
	for _, d := range s.righe {
		soppresso := d.TriageState == model.TriageFalsePositive || d.TriageState == model.TriageAcceptedRisk
		switch f.Triage {
		case findings.TriageActive:
			if soppresso {
				continue
			}
		case findings.TriageSuppressed:
			if !soppresso {
				continue
			}
		}
		if len(f.WorkflowIDs) > 0 && !contiene(f.WorkflowIDs, d.WorkflowID) {
			continue
		}
		if n >= limit {
			return nil
		}
		n++
		if err := fn(d); err != nil {
			return err
		}
	}
	return nil
}

func (s *sorgenteFinta) MetaFor(hosts []string) (map[string]model.AssetMeta, error) {
	if s.errMeta != nil {
		return nil, s.errMeta
	}
	out := map[string]model.AssetMeta{}
	for _, h := range hosts {
		if m, ok := s.meta[h]; ok {
			out[h] = m
		}
	}
	return out, nil
}

func contiene(xs []uint, x uint) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// relazioniFinte sono le relazioni materializzate.
type relazioniFinte struct {
	rs     []findingkit.Relazione
	oltre  bool
	err    error
	filtro []uint
}

func (r *relazioniFinte) LeggiPer(wf []uint, _ int, _ accesso.Accesso) ([]findingkit.Relazione, bool, error) {
	r.filtro = wf
	return r.rs, r.oltre, r.err
}

func finding(wf uint, asset, kind, key, sev string, porta int) dto.FindingDTO {
	f := plugincontract.Finding{Asset: asset, Kind: kind, Key: key}
	return dto.FindingDTO{
		Fingerprint: f.Fingerprint(), WorkflowID: wf, Asset: asset, Host: plugincontract.HostOf(asset),
		Kind: kind, Key: key, Severity: sev, Title: kind + " " + key, Port: porta, Protocol: "tcp",
		Status: model.FindingOpen,
	}
}

func meta(crit string, tags ...string) model.AssetMeta {
	return model.AssetMeta{Criticality: crit, CriticalityRank: model.CriticalityRankOf(crit), Tags: findings.JoinTags(tags)}
}

func nuovo(src *sorgenteFinta, rel *relazioniFinte) *Executor {
	e := New(&registroFinto{})
	e.Findings = src
	e.Relazioni = rel
	return e
}

func esegui(t *testing.T, e *Executor, cfg string, data map[string]any) plugincontract.Output {
	t.Helper()
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(cfg), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func percorsi(t *testing.T, out plugincontract.Output) []plugincontract.Finding {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		t.Fatalf("findings non emessa: %+v", out.Data[PortResult])
	}
	b, _ := json.Marshal(v)
	var fs []plugincontract.Finding
	if err := json.Unmarshal(b, &fs); err != nil {
		t.Fatal(err)
	}
	return fs
}

func sommario(out plugincontract.Output) map[string]any {
	return out.Data[PortResult].(map[string]any)
}
