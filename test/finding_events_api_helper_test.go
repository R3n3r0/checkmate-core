package test

import (
	"encoding/json"
	"sync"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// ricevitore è un nodo finto a valle di finding-events: ricorda cosa gli
// arriva sulla porta findings, una lista per esecuzione.
type ricevitore struct {
	mu    sync.Mutex
	visti [][]map[string]any
}

func (r *ricevitore) runner() *fakeRunner {
	return &fakeRunner{
		manifest: plugincontract.Manifest{Name: "fd-sink", APIVersion: plugincontract.APIVersion,
			Inputs:  []plugincontract.Port{{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Required: true}},
			Outputs: []plugincontract.Port{{Name: "sent", Type: "status"}}},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			b, _ := json.Marshal(in.Data[plugincontract.FindingsPort])
			var lista []map[string]any
			_ = json.Unmarshal(b, &lista)
			r.mu.Lock()
			defer r.mu.Unlock()
			r.visti = append(r.visti, lista)
			return plugincontract.Output{Data: map[string]any{"sent": true}}, nil
		},
	}
}

func (r *ricevitore) prendi() [][]map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.visti
	r.visti = nil
	return out
}

func setupEventiRouter(t *testing.T, scan *scanFinti, sink *ricevitore) (*gin.Engine, *gorm.DB, *pluginhost.Registry) {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	registry := pluginhost.NewRegistry()
	_, err := registry.Register(scan.runner())
	require.NoError(t, err)
	_, err = registry.Register(sink.runner())
	require.NoError(t, err)
	router := gin.New()
	init := startup.NewInitServiceImpl(db, router, registry)
	init.InitDb()
	init.InitRoute()
	t.Cleanup(init.Shutdown)
	return router, db, registry
}
