package test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// manifestRunner è un plugin di cui serve solo il manifest.
type manifestRunner struct{ m plugincontract.Manifest }

func (r manifestRunner) Manifest() plugincontract.Manifest { return r.m }
func (manifestRunner) Runtime() pluginhost.Runtime         { return pluginhost.RuntimeSubprocess }
func (manifestRunner) Close() error                        { return nil }
func (manifestRunner) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, errors.New("solo il manifest: il test delle ricette non esegue i plugin")
}

// leggiManifest avvia il binario e chiede il manifest con il protocollo stdio,
// senza il controllo dei comandi richiesti (Requires) che fa il loader.
func leggiManifest(path string) (plugincontract.Manifest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	in, err := cmd.StdinPipe()
	if err != nil {
		return plugincontract.Manifest{}, err
	}
	outp, err := cmd.StdoutPipe()
	if err != nil {
		return plugincontract.Manifest{}, err
	}
	if err := cmd.Start(); err != nil {
		return plugincontract.Manifest{}, err
	}
	defer func() {
		_ = in.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	sc := bufio.NewScanner(outp)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	if !sc.Scan() {
		return plugincontract.Manifest{}, fmt.Errorf("%s: nessun handshake", path)
	}
	var hs plugincontract.Handshake
	if err := json.Unmarshal(sc.Bytes(), &hs); err != nil || hs.Magic != plugincontract.HandshakeMagic {
		return plugincontract.Manifest{}, fmt.Errorf("%s: handshake non valido", path)
	}
	if _, err := fmt.Fprintln(in, `{"method":"`+plugincontract.MethodManifest+`"}`); err != nil {
		return plugincontract.Manifest{}, err
	}
	if !sc.Scan() {
		return plugincontract.Manifest{}, fmt.Errorf("%s: nessun manifest", path)
	}
	var resp plugincontract.WireResponse
	if err := json.Unmarshal(sc.Bytes(), &resp); err != nil || !resp.OK || resp.Manifest == nil {
		return plugincontract.Manifest{}, fmt.Errorf("%s: risposta al manifest non valida", path)
	}
	return *resp.Manifest, nil
}

// registroRicette compila i plugin delle ricette e ne registra i manifest.
var pacchettiMancanti = map[string]bool{}

func (r *ricetta) pluginMancanti() []string {
	var out []string
	for _, n := range r.nodi {
		nome := n.plugin
		if i := strings.IndexByte(nome, '@'); i >= 0 {
			nome = nome[:i]
		}
		if pacchettiMancanti[nome] {
			out = append(out, nome)
		}
	}
	return out
}

func registroRicette(t *testing.T) *pluginhost.Registry {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go non disponibile: servono i binari dei plugin")
	}
	_, file, _, _ := runtime.Caller(0)
	radice := filepath.Dir(filepath.Dir(file))
	dir := t.TempDir()
	pacchetti := make([]string, 0, len(pacchettoDi))
	for nome, p := range pacchettoDi {
		if _, err := os.Stat(filepath.Join(radice, "plugins", p)); err != nil {
			pacchettiMancanti[nome] = true
			continue
		}
		pacchetti = append(pacchetti, "./plugins/"+p)
	}
	sort.Strings(pacchetti)
	cmd := exec.Command("go", append([]string{"build", "-o", dir + string(os.PathSeparator)}, pacchetti...)...)
	cmd.Dir = radice
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compilazione dei plugin: %v\n%s", err, out)
	}
	reg := pluginhost.NewRegistry()
	for nome, p := range pacchettoDi {
		if pacchettiMancanti[nome] {
			continue
		}
		m, err := leggiManifest(filepath.Join(dir, p))
		require.NoError(t, err)
		require.Equal(t, nome, m.Name, "il plugin di plugins/%s", p)
		_, err = reg.Register(manifestRunner{m})
		require.NoError(t, err)
	}
	return reg
}

func routerRicette(t *testing.T, reg *pluginhost.Registry) *gin.Engine {
	t.Helper()
	logger.InitLogger()
	db := apriDB(t)
	router := gin.New()
	init := startup.NewInitServiceImpl(db, router, reg)
	init.InitDb()
	init.InitRoute()
	t.Cleanup(init.Shutdown)
	return router
}

// TestRicetteRoadmap crea ogni ricetta con l'API dei workflow.
func TestRicetteRoadmap(t *testing.T) {
	reg := registroRicette(t)
	router := routerRicette(t, reg)
	for _, r := range ricetteRoadmap() {
		t.Run(r.nome, func(t *testing.T) {
			if m := r.pluginMancanti(); len(m) > 0 {
				t.Skipf("ricetta usa plugin non presenti in questa edizione: %v", m)
			}
			require.Empty(t, controllaCicli(r, reg), "cicli")
			w := call(router, http.MethodPost, "/api/workflows", r.richiesta(), nil)
			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			var wf dto.WorkflowResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
			require.Len(t, wf.Nodes, len(r.nodi))
			require.Len(t, wf.Edges, len(r.archi))
			d := call(router, http.MethodDelete, fmt.Sprintf("/api/workflows/%d", wf.ID), nil, nil)
			require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, d.Code, d.Body.String())
		})
	}

	if pacchettiMancanti["compliance-map"] {
		return // compliance-map non c'è in questa edizione
	}
	// La prima forma di R10 (cron con compliance-map → evidence-pack) non
	// si crea: compliance-map ha bisogno dei finding a monte.
	vecchia := nuova("R10 come nella prima roadmap").
		n("compliance", "compliance-map", "").
		n("pack", "evidence-pack@builtin", `{"framework":"nis2"}`).
		e("compliance.report", "pack.compliance")
	w := call(router, http.MethodPost, "/api/workflows", vecchia.richiesta(), nil)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "richiede l'ingresso")
}
