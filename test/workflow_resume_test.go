package test

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// pianoRipresa decide cosa fanno i plugin finti della ripresa e conta le
// chiamate.
type pianoRipresa struct {
	mu       sync.Mutex
	chiamate map[string]int
	sorgente []plugincontract.Finding
	fragile  []plugincontract.Finding
	rompi    bool
	// ferma, se impostato, tiene fermo rs-dopo finché non viene chiuso;
	// arrivato segnala che rs-dopo è partito.
	ferma, arrivato chan struct{}
}

func (p *pianoRipresa) set(rompi bool, sorgente, fragile []plugincontract.Finding) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rompi, p.sorgente, p.fragile = rompi, sorgente, fragile
}

func (p *pianoRipresa) quante(id string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chiamate[id]
}

func (p *pianoRipresa) runner(nome string) *fakeRunner {
	ports := []plugincontract.Port{
		{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings},
		{Name: "out", Type: plugincontract.TypeAny},
	}
	m := plugincontract.Manifest{Name: nome, APIVersion: plugincontract.APIVersion, Outputs: ports}
	if nome != "rs-src" {
		m.Inputs = []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}}
	}
	return &fakeRunner{manifest: m, execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
		p.mu.Lock()
		ferma, arrivato := p.ferma, p.arrivato
		p.mu.Unlock()
		if nome == "rs-dopo" && ferma != nil {
			arrivato <- struct{}{}
			<-ferma
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.chiamate == nil {
			p.chiamate = map[string]int{}
		}
		p.chiamate[nome]++
		data := map[string]any{"out": nome}
		switch nome {
		case "rs-src":
			data[plugincontract.FindingsPort] = plugincontract.FindingsData(p.sorgente)
		case "rs-fragile":
			if p.rompi {
				return plugincontract.Output{}, errors.New("bersaglio irraggiungibile")
			}
			data[plugincontract.FindingsPort] = plugincontract.FindingsData(p.fragile)
		}
		return plugincontract.Output{Data: data}, nil
	}}
}

func setupRipresa(t *testing.T, p *pianoRipresa) (*gin.Engine, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	registry := pluginhost.NewRegistry()
	for _, n := range []string{"rs-src", "rs-fragile", "rs-dopo"} {
		_, err := registry.Register(p.runner(n))
		require.NoError(t, err)
	}
	router := gin.New()
	init := startup.NewInitServiceImpl(db, router, registry)
	init.InitDb()
	init.InitRoute()
	t.Cleanup(init.Shutdown)
	return router, db
}

// creaGrafoRipresa: sorgente -> fragile -> dopo.
func creaGrafoRipresa(t *testing.T, router *gin.Engine, db *gorm.DB, nome string) dto.WorkflowResponse {
	t.Helper()
	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name: nome,
		Nodes: []dto.NodeCreateDTO{
			{Key: "s", Name: "sorgente", PluginID: "rs-src@so"},
			{Key: "f", Name: "fragile", PluginID: "rs-fragile@so", Config: json.RawMessage(`{"porte":"web"}`)},
			{Key: "d", Name: "dopo", PluginID: "rs-dopo@so"},
		},
		Edges: []dto.EdgeCreateDTO{
			{FromKey: "s", FromPort: "out", ToKey: "f", ToPort: "in"},
			{FromKey: "f", FromPort: "out", ToKey: "d", ToPort: "in"},
		},
	}, nil)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, pluginhost.NewRegistry()).Delete(wf.ID) })
	return wf
}

func eseguiRun(t *testing.T, router *gin.Engine, path string) (int, dto.RunResponse, string) {
	t.Helper()
	w := call(router, http.MethodPost, path, nil, nil)
	var run dto.RunResponse
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	}
	return w.Code, run, w.Body.String()
}

// riusati ritorna, per nome del nodo, se il suo esito è riusato.
func riusati(wf dto.WorkflowResponse, run dto.RunResponse) map[string]bool {
	nomi := map[uint]string{}
	for _, n := range wf.Nodes {
		nomi[n.ID] = n.Name
	}
	out := map[string]bool{}
	for _, nr := range run.NodeRuns {
		out[nomi[nr.NodeID]] = nr.Reused
	}
	return out
}
