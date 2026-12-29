package test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// pianoApprovazioni conta le chiamate dei plugin finti e tiene l'ultima
// richiesta arrivata alla notifica.
type pianoApprovazioni struct {
	mu       sync.Mutex
	chiamate map[string]int
	avviso   map[string]any
}

func (p *pianoApprovazioni) quante(nome string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chiamate[nome]
}

func (p *pianoApprovazioni) ultimoAvviso() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.avviso
}

func (p *pianoApprovazioni) runner(nome string) *fakeRunner {
	m := plugincontract.Manifest{Name: nome, APIVersion: plugincontract.APIVersion,
		Outputs: []plugincontract.Port{{Name: "out", Type: plugincontract.TypeAny}}}
	if nome != "ap-src" {
		m.Inputs = []plugincontract.Port{{Name: "in", Type: plugincontract.TypeAny}, {Name: "alert", Type: plugincontract.TypeAny}}
	}
	return &fakeRunner{manifest: m, execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.chiamate == nil {
			p.chiamate = map[string]int{}
		}
		p.chiamate[nome]++
		out := plugincontract.Output{Data: map[string]any{"out": nome}}
		if nome == "ap-notifica" {
			// Come notify: il testo consegnato finisce anche nell'output.
			a, _ := in.Data["alert"].(map[string]any)
			p.avviso = a
			render, _ := json.Marshal(map[string]any{"text": fmt.Sprint(a["summary"])})
			out.Render = render
		}
		if nome == "ap-src" {
			out.Data["out"] = map[string]any{"piano": "apri 3 ticket"}
		}
		return out, nil
	}}
}

// envApprovazioni imposta token, chiave dei segreti e indirizzo pubblico.
func envApprovazioni(t *testing.T) {
	t.Setenv("API_TOKEN", "ap-op")
	t.Setenv("ADMIN_TOKEN", "ap-adm")
	t.Setenv("ALLOWED_HOSTS", "")
	t.Setenv("BIND_ADDR", "")
	t.Setenv("CHECKMATE_SECRET_KEY", "")
	t.Setenv("CHECKMATE_SECRET_KEY_FILE", filepath.Join(t.TempDir(), "secret.key"))
	t.Setenv(approvals.EnvPublicURL, "https://checkmate.example.com")
}

// avviaApprovazioni avvia il server (o lo riavvia, sullo stesso database).
func avviaApprovazioni(t *testing.T, p *pianoApprovazioni) (*gin.Engine, *gorm.DB) {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	registry := pluginhost.NewRegistry()
	for _, n := range []string{"ap-src", "ap-notifica", "ap-dopo", "ap-rifiuto"} {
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

var (
	operatore = map[string]string{"Authorization": "Bearer ap-op"}
	amministr = map[string]string{"Authorization": "Bearer ap-adm"}
)
