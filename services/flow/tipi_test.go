package flow

import (
	"context"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// catalogoTipi ha un produttore di bersagli fuori scope, il loro unico
// consumatore e un nodo generico con porte "any".
type catalogoTipi struct{}

func (catalogoTipi) Get(id string) (pluginhost.Entry, bool) {
	var m plugincontract.Manifest
	switch id {
	case "ricerca@so":
		m = plugincontract.Manifest{Name: "ricerca", Outputs: []plugincontract.Port{
			{Name: "candidates", Type: plugincontract.TypeUnscoped},
			{Name: "summary", Type: plugincontract.TypeAny},
		}}
	case "scope@so":
		m = plugincontract.Manifest{Name: "scope", Inputs: []plugincontract.Port{
			{Name: "search", Type: plugincontract.TypeUnscoped},
			{Name: "sources", Type: plugincontract.TypeAny},
		}, Outputs: []plugincontract.Port{{Name: "host", Type: "host"}}}
	case "generico@so":
		m = plugincontract.Manifest{Name: "generico", Inputs: []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}},
			Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny}}}
	default:
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: m.Name, Manifest: m}, true
}

func (catalogoTipi) Execute(context.Context, string, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}

func grafo(da, porta, a, ingresso string) *dto.WorkflowCreateRequest {
	return &dto.WorkflowCreateRequest{
		Name: "tipi",
		Nodes: []dto.NodeCreateDTO{
			{Key: "a", PluginID: da},
			{Key: "b", PluginID: a},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: porta, ToKey: "b", ToPort: ingresso}},
	}
}

// Una porta "unscoped" non passa dal jolly "any": i bersagli di una ricerca
// a pagamento arrivano solo allo scope.
func TestPorteUnscoped(t *testing.T) {
	s := &Service{registry: catalogoTipi{}}
	casi := []struct {
		nome                   string
		da, porta, a, ingresso string
		ok                     bool
	}{
		{"verso lo scope", "ricerca@so", "candidates", "scope@so", "search", true},
		{"verso un ingresso any", "ricerca@so", "candidates", "generico@so", "in", false},
		{"any verso unscoped", "generico@so", "out", "scope@so", "search", false},
		{"any resta jolly", "generico@so", "out", "scope@so", "sources", true},
		{"il sommario è any", "ricerca@so", "summary", "generico@so", "in", true},
	}
	for _, c := range casi {
		err := s.validateGraph(grafo(c.da, c.porta, c.a, c.ingresso))
		if c.ok && err != nil {
			t.Errorf("%s: errore inatteso %v", c.nome, err)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), "unscoped")) {
			t.Errorf("%s: atteso il rifiuto della porta unscoped, ottenuto %v", c.nome, err)
		}
	}
}
