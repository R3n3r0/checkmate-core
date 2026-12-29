package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/settings"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// openaiFinto è un endpoint HTTP che risponde come l'API OpenAI: prima una
// tool call, poi il testo finale. Verifica, senza rete, che il componente
// eino-ext riceva gli strumenti con lo schema giusto, con endpoint, chiave e
// modello risolti dalle impostazioni, e che le tool call tornino all'agente.
type openaiFinto struct {
	mu       sync.Mutex
	richiest []map[string]any
	headers  []http.Header
	percorsi []string
}

var risposteOpenAI = []string{
	`{"id":"c1","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"tls-check_subprocess","arguments":"{\"host\":\"example.com\",\"port\":443}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`,
	`{"id":"c2","object":"chat.completion","created":2,"model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"Certificato valido."},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":5,"total_tokens":25}}`,
}

func (p *openaiFinto) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(b, &req)
	// Prima la tool call; quando la conversazione contiene già il risultato
	// dello strumento, il testo finale.
	i := 0
	if strings.Contains(string(b), `"role":"tool"`) {
		i = 1
	}
	p.mu.Lock()
	p.richiest = append(p.richiest, req)
	p.headers = append(p.headers, r.Header.Clone())
	p.percorsi = append(p.percorsi, r.URL.Path)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, risposteOpenAI[i])
}

func (p *openaiFinto) quante() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.richiest)
}

// serverFinto avvia un endpoint OpenAI finto.
func serverFinto(t *testing.T) (*openaiFinto, *httptest.Server) {
	t.Helper()
	var pf openaiFinto
	srv := httptest.NewServer(&pf)
	t.Cleanup(srv.Close)
	return &pf, srv
}

func pulisciAmbiente(t *testing.T) {
	t.Helper()
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
}

// eseguiNodo lancia il nodo con lo strumento tls-check e la config data.
func eseguiNodo(t *testing.T, e *Executor, extra map[string]any) plugincontract.Output {
	t.Helper()
	cfg := cfgBase(idTLS)
	for k, v := range extra {
		cfg[k] = v
	}
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfg)})
	require.NoError(t, err)
	return out
}

// storeDiProva apre un DB SQLite temporaneo con la tabella settings.
func storeDiProva(t *testing.T) *settings.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "s.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Setting{}))
	k := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	return settings.NuovoStore(db, settings.NuovoCifratore(k, ""))
}
