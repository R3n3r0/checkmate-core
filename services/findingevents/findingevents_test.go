package findingevents

import (
	"context"
	"encoding/json"
	"testing"
	"time"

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

// metaFinti dà owner team-web all'host 10.0.0.1.
type metaFinti struct{ err error }

func (m metaFinti) MetaFor(hosts []string) (map[string]model.AssetMeta, error) {
	if m.err != nil {
		return nil, m.err
	}
	out := map[string]model.AssetMeta{}
	for _, h := range hosts {
		if h == "10.0.0.1" {
			out[h] = model.AssetMeta{Host: h, Owner: "team-web", Tags: ",dmz,", Criticality: "high"}
		}
	}
	return out, nil
}

var ora = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

func riga(asset, key, sev string) model.Finding {
	f := plugincontract.Finding{Asset: asset, Kind: "open-port", Key: key}
	return model.Finding{
		ID: 1, Fingerprint: f.Fingerprint(), WorkflowID: 3, Asset: asset, Host: findings.HostOf(asset),
		Kind: "open-port", Key: key, Severity: sev, Title: "porta " + key, Port: 23, Protocol: "tcp",
		Evidence: `{"banner":"x"}`, References: `["https://example.org"]`,
		Status: model.FindingOpen, FirstSeen: ora, LastSeen: ora,
	}
}

func esegui(t *testing.T, e *Executor, fase *Fase, config string) (plugincontract.Output, error) {
	t.Helper()
	ctx := context.Background()
	if fase != nil {
		ctx = ConFase(ctx, fase)
	}
	return e.Execute(ctx, ID, plugincontract.Input{Config: json.RawMessage(config)})
}

func lista(t *testing.T, v any) []map[string]any {
	t.Helper()
	b, _ := json.Marshal(v)
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
