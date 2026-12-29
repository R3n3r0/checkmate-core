package flow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// catalogoAppr ha i plugin dei test: scan@t (net:private, campo host),
// iter@t (itera su elementi), gen@t (dentro il ciclo: un host per
// elemento, con prefisso), raccogli@t (collettore) e rotto@t (fallisce).
type catalogoAppr struct {
	mu       sync.Mutex
	chiamate map[string]int
	visti    map[string][]plugincontract.Input
	elementi []any
	prefisso string
}

func (c *catalogoAppr) manifest(id string) (plugincontract.Manifest, bool) {
	in := []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}}
	out := []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny}}
	switch id {
	case "scan@t":
		return plugincontract.Manifest{Name: "scan", Inputs: in, Outputs: out,
			Effects:      []plugincontract.Effect{plugincontract.EffectNetPrivate},
			ConfigSchema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`)}, true
	case "iter@t", "gen@t", "rotto@t":
		return plugincontract.Manifest{Name: strings.TrimSuffix(id, "@t"), Inputs: in, Outputs: out,
			Effects: []plugincontract.Effect{plugincontract.EffectNone}}, true
	case "raccogli@t":
		return plugincontract.Manifest{Name: "raccogli", Inputs: in, Outputs: out, Collects: true,
			Effects: []plugincontract.Effect{plugincontract.EffectNone}}, true
	}
	return plugincontract.Manifest{}, false
}

func (c *catalogoAppr) ManifestOf(id string) (plugincontract.Manifest, bool) { return c.manifest(id) }

func (c *catalogoAppr) Get(id string) (pluginhost.Entry, bool) {
	m, ok := c.manifest(id)
	return pluginhost.Entry{ID: id, Name: m.Name, Manifest: m}, ok
}

func (c *catalogoAppr) Execute(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.chiamate == nil {
		c.chiamate, c.visti = map[string]int{}, map[string][]plugincontract.Input{}
	}
	c.chiamate[id]++
	c.visti[id] = append(c.visti[id], in)
	switch id {
	case "iter@t":
		return plugincontract.Output{Items: c.elementi, ItemsPort: "out"}, nil
	case "gen@t":
		return plugincontract.Output{Data: map[string]any{"out": map[string]any{"host": fmt.Sprint(c.prefisso, in.Data["in"], ".interno.example")}}}, nil
	case "rotto@t":
		return plugincontract.Output{}, errors.New("rotto")
	}
	return plugincontract.Output{Data: map[string]any{"out": id}}, nil
}

func (c *catalogoAppr) quante(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chiamate[id]
}
