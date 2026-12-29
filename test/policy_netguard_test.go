package test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// pluginRicercaSorgente è un plugin vero, in un processo isolato, che fa
// quello che fa uno scanner che segue un link: si collega con netguard alla
// URL del campo "pagina", che la policy non legge come bersaglio (non è un
// nome del vocabolario né ha x-target). Solo netguard può fermarlo.
const pluginRicercaSorgente = `package main

import (
	"context"
	"encoding/json"
	"io"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
)

type p struct{}

func (p) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name: "ng-fetch", Version: "0.0.1", APIVersion: plugincontract.APIVersion,
		Category: plugincontract.CategoryScan,
		Effects:  []plugincontract.Effect{plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(` + "`" + `{"type":"object","properties":{"pagina":{"type":"string"}}}` + "`" + `),
		Outputs:  []plugincontract.Port{{Name: "result", Type: "any"}},
	}
}

func (p) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg struct{ Pagina string ` + "`" + `json:"pagina"` + "`" + ` }
	if err := json.Unmarshal(in.Config, &cfg); err != nil {
		return plugincontract.Output{}, err
	}
	resp, err := netguard.Client(5 * time.Second).Get(cfg.Pagina)
	if err != nil {
		return plugincontract.Output{}, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return plugincontract.Output{Data: map[string]any{"result": string(b)}}, nil
}

func main() { serve.Serve(p{}) }
`

// compilaPlugin compila il sorgente di un plugin dentro il modulo.
func compilaPlugin(t *testing.T, src string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}
	if runtime.GOOS == "windows" {
		t.Skip("plugin subprocess di test non supportati su windows")
	}
	radice, err := filepath.Abs("..")
	require.NoError(t, err)
	dir, err := os.MkdirTemp(filepath.Join(radice, "test"), "pluginng")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600))
	bin := filepath.Join(t.TempDir(), "plugin")
	cmd := exec.Command("go", "build", "-o", bin, filepath.Join(dir, "main.go"))
	cmd.Dir = radice
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return bin
}

// TestAmbitiANetguard (passo 6b): un plugin che si collega a un host che il
// controllo preventivo non vede (un campo che la policy non legge) passa in
// off e in registra, e in applica la sua connessione la rifiuta netguard,
// con gli ambiti che l'host gli ha passato per quell'esecuzione.
func TestAmbitiANetguard(t *testing.T) {
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	bin := compilaPlugin(t, pluginRicercaSorgente)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "raggiunto") }))
	defer srv.Close()

	router, db, idp, registry := oidcEnvCon(t, &scanFinti{})
	run, err := pluginhost.LoadSubprocessWithLimits(bin, pluginhost.DefaultLimits())
	require.NoError(t, err)
	require.True(t, run.ApplicaAmbiti(), "l'SDK lo dice nell'handshake")
	e, err := registry.Register(run)
	require.NoError(t, err)
	t.Cleanup(func() { registry.Unregister(e.ID) })
	senzaRegole(t, db)
	senzaModalita(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}
	manda := func(metodo, percorso string, body any, atteso int) string {
		t.Helper()
		b, _ := json.Marshal(body)
		w := browser(router, metodo, percorso, string(b), ada, sameOrigin)
		require.Equal(t, atteso, w.Code, w.Body.String())
		return w.Body.String()
	}
	team := "ng"
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal([]byte(manda(http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name: "ambiti-netguard", Team: &team,
		Nodes: []dto.NodeCreateDTO{{Key: "f", Name: "fetch", PluginID: e.ID, Config: json.RawMessage(fmt.Sprintf(`{"pagina":%q}`, srv.URL))}},
	}, http.StatusCreated)), &wf))
	lancia := func() dto.NodeRunResponse {
		t.Helper()
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal([]byte(manda(http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, http.StatusOK)), &r))
		w := browser(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", r.ID), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.Len(t, r.NodeRuns, 1)
		require.NotNil(t, r.NodeRuns[0].Policy)
		return r.NodeRuns[0]
	}

	// Off: nessun ambito, il plugin raggiunge il server.
	nr := lancia()
	assert.Equal(t, model.RunSuccess, nr.Status, nr.Error)
	assert.Contains(t, string(nr.Output), "raggiunto")
	assert.Empty(t, nr.Policy.Netguard)

	// L'ambito del team non comprende 127.0.0.1. Il controllo preventivo
	// non vede bersagli e consente: la connessione la giudica netguard.
	manda(http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "rete ng", "team": team, "outcome": "consenti", "targets": []string{"10.1.0.0/16"}}, http.StatusCreated)
	manda(http.MethodPut, "/api/admin/policy/modes/"+team, map[string]string{"mode": "applica"}, http.StatusOK)
	nr = lancia()
	assert.Equal(t, model.RunFailed, nr.Status)
	assert.Equal(t, "consenti", nr.Policy.Esito)
	assert.Equal(t, "nessun bersaglio dichiarato nella config o negli ingressi", nr.Policy.Motivo)
	assert.Equal(t, "applica", nr.Policy.Netguard)
	assert.Contains(t, nr.Error, "connessione a 127.0.0.1 rifiutata: fuori dagli ambiti autorizzati")

	// Off subito dopo: l'esecuzione non eredita l'ambito di quella prima,
	// anche se lo stesso processo serve tutte le chiamate.
	manda(http.MethodDelete, "/api/admin/policy/modes/"+team, nil, http.StatusNoContent)
	nr = lancia()
	assert.Equal(t, model.RunSuccess, nr.Status, nr.Error)
	assert.Empty(t, nr.Policy.Netguard)

	// Registra: la connessione fuori parte (e finisce nel log).
	manda(http.MethodPut, "/api/admin/policy/modes/"+team, map[string]string{"mode": "registra"}, http.StatusOK)
	nr = lancia()
	assert.Equal(t, model.RunSuccess, nr.Status, nr.Error)
	assert.Equal(t, "registra", nr.Policy.Netguard)

	// Con l'host nell'ambito, in applica, passa.
	manda(http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "loopback ng", "team": team, "outcome": "consenti", "targets": []string{"127.0.0.1"}}, http.StatusCreated)
	manda(http.MethodPut, "/api/admin/policy/modes/"+team, map[string]string{"mode": "applica"}, http.StatusOK)
	nr = lancia()
	assert.Equal(t, model.RunSuccess, nr.Status, nr.Error)
	assert.Contains(t, string(nr.Output), "raggiunto")
	assert.Equal(t, "applica", nr.Policy.Netguard)
}
