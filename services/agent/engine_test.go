package agent

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
	"gorm.io/gorm"
)

// runnerSo è un runnerFinto con runtime .so, per cui il registry non pone
// limiti di concorrenza.
type runnerSo struct{ runnerFinto }

func (r *runnerSo) Runtime() pluginhost.Runtime { return pluginhost.RuntimeSo }

// Il decoratore soddisfa le interfacce facoltative dell'engine e le inoltra
// al registry.
func TestDecoratoreConcorrenza(t *testing.T) {
	var _ flow.Concorrenza = (*Executor)(nil)
	var _ flow.Descrittore = (*Executor)(nil)
	var _ flow.Catalogo = (*Executor)(nil)

	mu := &sync.Mutex{}
	reg := pluginhost.NewRegistry()
	_, err := reg.Register(&runnerFinto{m: manifestFinti[idTLS], mu: mu, fn: func() (plugincontract.Output, error) { return findingOut(), nil }})
	require.NoError(t, err)
	_, err = reg.Register(&runnerSo{runnerFinto{m: plugincontract.Manifest{Name: "veloce", APIVersion: 1}, mu: mu}})
	require.NoError(t, err)

	e := New(reg)
	assert.Equal(t, reg.ChiamateParallele(idTLS), e.ChiamateParallele(idTLS))
	assert.Equal(t, 1, e.ChiamateParallele(idTLS), "subprocess: una alla volta")
	assert.Equal(t, 0, e.ChiamateParallele("veloce@so"), ".so: nessun limite")
	assert.Equal(t, ChiamateParalleleAgente, e.ChiamateParallele(ID))
	// Un registry che non sa dire la concorrenza: default prudente.
	assert.Equal(t, 1, New(&registroFinto{}).ChiamateParallele(idTLS))
}

// Un nodo che aggrega (Collects) continua a chiudere il ciclo quando
// l'engine passa dal decoratore: ManifestOf arriva al registry.
func TestCollectAttraversoIlDecoratore(t *testing.T) {
	mu := &sync.Mutex{}
	var giri, raccolte int
	var raccolto any
	reg := pluginhost.NewRegistry()
	for _, r := range []*runnerSo{
		{runnerFinto{m: plugincontract.Manifest{Name: "sorgente", APIVersion: 1}, mu: mu, fn: func() (plugincontract.Output, error) {
			return plugincontract.Output{Items: []any{"a", "b", "c"}}, nil
		}}},
	} {
		_, err := reg.Register(r)
		require.NoError(t, err)
	}
	_, err := reg.Register(&runnerConIngresso{m: plugincontract.Manifest{Name: "elabora", APIVersion: 1}, fn: func(in plugincontract.Input) plugincontract.Output {
		mu.Lock()
		giri++
		mu.Unlock()
		return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}
	}})
	require.NoError(t, err)
	_, err = reg.Register(&runnerConIngresso{m: plugincontract.Manifest{Name: "raccogli", APIVersion: 1, Collects: true}, fn: func(in plugincontract.Input) plugincontract.Output {
		mu.Lock()
		raccolte++
		raccolto = in.Data["in"]
		mu.Unlock()
		return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}
	}})
	require.NoError(t, err)

	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gorm.Model{ID: 1}, Name: "sorgente", PluginID: "sorgente@so"},
			{Model: gorm.Model{ID: 2}, Name: "elabora", PluginID: "elabora@so"},
			{Model: gorm.Model{ID: 3}, Name: "raccogli", PluginID: "raccogli@so"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
		},
	}
	res := flow.NewEngine(New(reg)).Run(context.Background(), wf)
	require.Equal(t, model.RunSuccess, res.Status, "%v", res.Err)
	assert.Equal(t, 3, giri)
	assert.Equal(t, 1, raccolte, "il nodo che aggrega gira una volta sola")
	assert.ElementsMatch(t, []any{"a", "b", "c"}, raccolto)
}

// runnerConIngresso è un plugin .so che vede l'ingresso.
type runnerConIngresso struct {
	m  plugincontract.Manifest
	fn func(plugincontract.Input) plugincontract.Output
}

func (r *runnerConIngresso) Manifest() plugincontract.Manifest { return r.m }
func (r *runnerConIngresso) Runtime() pluginhost.Runtime       { return pluginhost.RuntimeSo }
func (r *runnerConIngresso) Close() error                      { return nil }
func (r *runnerConIngresso) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	return r.fn(in), nil
}
