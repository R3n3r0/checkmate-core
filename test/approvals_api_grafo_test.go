package test

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/flow"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// creaGrafoApprovazione: sorgente -> gate; gate.pending -> notifica;
// gate.approved -> dopo; gate.rejected -> rifiuto.
func creaGrafoApprovazione(t *testing.T, router *gin.Engine, db *gorm.DB, nome, cfg string) dto.WorkflowResponse {
	t.Helper()
	w := call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
		Name:  nome,
		Nodes: grafoApprovazione(nil, cfg),
		Edges: archiApprovazione,
	}, operatore)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	t.Cleanup(func() { _ = flow.NewService(db, pluginhost.NewRegistry()).Delete(wf.ID) })
	return wf
}

func grafoApprovazione(wf *dto.WorkflowResponse, cfg string) []dto.NodeCreateDTO {
	nodi := []dto.NodeCreateDTO{
		{Key: "s", Name: "sorgente", PluginID: "ap-src@so"},
		{Key: "g", Name: "gate", PluginID: approvals.ID, Config: json.RawMessage(cfg)},
		{Key: "n", Name: "notifica", PluginID: "ap-notifica@so"},
		{Key: "d", Name: "dopo", PluginID: "ap-dopo@so"},
		{Key: "r", Name: "rifiuto", PluginID: "ap-rifiuto@so"},
	}
	if wf != nil {
		for i := range nodi {
			nodi[i].ID = wf.Nodes[i].ID
		}
	}
	return nodi
}

var archiApprovazione = []dto.EdgeCreateDTO{
	{FromKey: "s", FromPort: "out", ToKey: "g", ToPort: "in"},
	{FromKey: "g", FromPort: "pending", ToKey: "n", ToPort: "alert"},
	{FromKey: "g", FromPort: "approved", ToKey: "d", ToPort: "in"},
	{FromKey: "g", FromPort: "rejected", ToKey: "r", ToPort: "in"},
}

func statiNodi(wf dto.WorkflowResponse, run dto.RunResponse) map[string]model.RunStatus {
	nomi := map[uint]string{}
	for _, n := range wf.Nodes {
		nomi[n.ID] = n.Name
	}
	out := map[string]model.RunStatus{}
	for _, nr := range run.NodeRuns {
		out[nomi[nr.NodeID]] = nr.Status
	}
	return out
}

func leggiRun(t *testing.T, router *gin.Engine, id uint) (dto.RunResponse, string) {
	t.Helper()
	w := call(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", id), nil, operatore)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	return run, w.Body.String()
}

// aspettaRun aspetta che il run arrivi allo stato indicato: la decisione lo
// fa proseguire in background.
func aspettaRun(t *testing.T, router *gin.Engine, id uint, stato model.RunStatus) dto.RunResponse {
	t.Helper()
	limite := time.Now().Add(10 * time.Second)
	for {
		run, _ := leggiRun(t, router, id)
		if run.Status == stato {
			return run
		}
		if time.Now().After(limite) {
			t.Fatalf("run %d è %s (%s), atteso %s", id, run.Status, run.Error, stato)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// approvazioneDelRun ritorna la richiesta del run.
func approvazioneDelRun(t *testing.T, router *gin.Engine, runID uint, hdr map[string]string) dto.ApprovalDTO {
	t.Helper()
	w := call(router, http.MethodGet, fmt.Sprintf("/api/approvals?run_id=%d", runID), nil, hdr)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page dto.ApprovalPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Items, 1)
	return page.Items[0]
}

// tokenDai link firmati arrivati alla notifica: approva e rifiuta.
func tokenDaiLink(t *testing.T, avviso map[string]any) (approva, rifiuta string) {
	t.Helper()
	// Come lo riceve un plugin subprocess: in JSON.
	b, err := json.Marshal(avviso["actions"])
	require.NoError(t, err)
	var azioni []map[string]any
	require.NoError(t, json.Unmarshal(b, &azioni))
	for _, m := range azioni {
		u, err := url.Parse(fmt.Sprint(m["url"]))
		require.NoError(t, err)
		tok := strings.TrimPrefix(u.Fragment, "t=")
		switch m["title"] {
		case "Approva":
			require.Equal(t, "/approve", u.Path)
			approva = tok
		case "Rifiuta":
			rifiuta = tok
		}
	}
	require.NotEmpty(t, approva, "manca il link firmato di approvazione: %v", avviso)
	require.NotEmpty(t, rifiuta)
	return approva, rifiuta
}

func decidi(router *gin.Engine, id uint, decisione string, hdr map[string]string) (int, string) {
	w := call(router, http.MethodPost, fmt.Sprintf("/api/approvals/%d/decision", id),
		map[string]string{"decision": decisione, "comment": "verificato"}, hdr)
	return w.Code, w.Body.String()
}
