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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ruolo minimo admin: l'operatore non decide, l'amministratore sì. Con un
// elenco di persone un token non basta.
func TestApprovazioneRuoloEPersone(t *testing.T) {
	envApprovazioni(t)
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)

	wf := creaGrafoApprovazione(t, router, db, "ap-admin", `{"approver_role":"admin"}`)
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status)
	ap := approvazioneDelRun(t, router, run.ID, operatore)
	assert.False(t, ap.CanDecide)
	assert.Contains(t, ap.Reason, "amministratore")
	code, body := decidi(router, ap.ID, "approve", operatore)
	assert.Equal(t, http.StatusForbidden, code, body)
	code, body = decidi(router, ap.ID, "approve", amministr)
	require.Equal(t, http.StatusOK, code, body)
	aspettaRun(t, router, run.ID, model.RunSuccess)

	wf2 := creaGrafoApprovazione(t, router, db, "ap-persone", `{"approvers":["ciso@example.com"]}`)
	w = call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf2.ID), nil, operatore)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	ap = approvazioneDelRun(t, router, run.ID, amministr)
	assert.Equal(t, []string{"ciso@example.com"}, ap.Approvers)
	code, body = decidi(router, ap.ID, "approve", amministr)
	assert.Equal(t, http.StatusForbidden, code, body)
	assert.Contains(t, body, "SSO")

	// Il nodo non esiste come plugin da eseguire da solo.
	w = call(router, http.MethodPost, "/api/plugins/execute", map[string]any{"plugin_id": approvals.ID}, operatore)
	assert.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
}

// Con l'SSO: il viewer non decide (Guard), l'operatore decide solo se la sua
// email è fra quelle del nodo.
func TestApprovazioneSSO(t *testing.T) {
	envApprovazioni(t)
	idp := newFakeIdP(t)
	t.Setenv("API_TOKEN", "ap-op")
	t.Setenv("OIDC_ISSUER", idp.srv.URL)
	t.Setenv("OIDC_INSECURE_ISSUER", "1")
	t.Setenv("OIDC_CLIENT_ID", idpClient)
	t.Setenv("OIDC_CLIENT_SECRET", "segreto")
	t.Setenv("OIDC_REDIRECT_URL", "http://localhost:8080/auth/callback")
	t.Setenv("OIDC_SCOPES", "")
	t.Setenv("OIDC_ROLES_CLAIM", "")
	t.Setenv("OIDC_ADMIN_GROUPS", "cm-admin")
	t.Setenv("OIDC_OPERATOR_GROUPS", "cm-op")
	t.Setenv("OIDC_VIEWER_GROUPS", "cm-view")
	t.Setenv("OIDC_ALLOWED_EMAIL_DOMAINS", "")
	t.Setenv("SESSION_IDLE", "")
	t.Setenv("SESSION_MAX", "")
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)
	wf := creaGrafoApprovazione(t, router, db, "ap-sso", `{"approvers":["erin@example.com"]}`)
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status, run.Error)
	ap := approvazioneDelRun(t, router, run.ID, operatore)
	percorso := fmt.Sprintf("/api/approvals/%d/decision", ap.ID)
	corpo := `{"decision":"approve","comment":"ok"}`

	idp.setUser("dave", "dave@example.com", "cm-view")
	viewer := []*http.Cookie{login(t, router)}
	assert.Equal(t, http.StatusOK, browser(router, http.MethodGet, "/api/approvals", "", viewer, nil).Code, "il viewer legge")
	w = browser(router, http.MethodPost, percorso, corpo, viewer, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "viewer")

	idp.setUser("gina", "gina@example.com", "cm-op")
	altro := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPost, percorso, corpo, altro, sameOrigin)
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "persone indicate")

	idp.setUser("erin", "Erin@Example.com", "cm-op")
	erin := []*http.Cookie{login(t, router)}
	w = browser(router, http.MethodPost, percorso, corpo, erin, nil)
	assert.Equal(t, http.StatusForbidden, w.Code, "con la sessione serve una richiesta same-origin")
	w = browser(router, http.MethodPost, percorso, corpo, erin, sameOrigin)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"decided_by":"Erin@Example.com"`)
	aspettaRun(t, router, run.ID, model.RunSuccess)
}

// Una richiesta scaduta: con on_timeout reject il run esce su rejected, con
// fail il run fallisce. Il controllo gira anche all'avvio.
func TestApprovazioneScadenza(t *testing.T) {
	envApprovazioni(t)
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)
	rifiuta := creaGrafoApprovazione(t, router, db, "ap-scade-reject", `{"timeout_hours":1}`)
	fallisce := creaGrafoApprovazione(t, router, db, "ap-scade-fail", `{"timeout_hours":1,"on_timeout":"fail"}`)

	var runs []dto.RunResponse
	for _, wf := range []dto.WorkflowResponse{rifiuta, fallisce} {
		w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
		var run dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
		require.Equal(t, model.RunWaiting, run.Status)
		runs = append(runs, run)
		// La scadenza passa mentre il server è spento.
		require.NoError(t, db.Model(&model.Approval{}).Where("run_id = ?", run.ID).
			Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error)
	}
	ap := approvazioneDelRun(t, router, runs[0].ID, operatore)
	code, body := decidi(router, ap.ID, "approve", operatore)
	assert.Equal(t, http.StatusConflict, code, "scaduta, non si decide più: %s", body)

	router, _ = avviaApprovazioni(t, p)
	finito := aspettaRun(t, router, runs[0].ID, model.RunSuccess)
	assert.Equal(t, model.RunSuccess, statiNodi(rifiuta, finito)["rifiuto"])
	ap = approvazioneDelRun(t, router, runs[0].ID, operatore)
	assert.Equal(t, "expired", ap.Status)
	assert.Equal(t, approvals.ViaScadenza, ap.DecidedVia)

	fallito := aspettaRun(t, router, runs[1].ID, model.RunFailed)
	assert.Contains(t, fallito.Error, "scaduta senza decisione")
}

// Un workflow cambiato mentre il run aspetta: la decisione è registrata, il
// run non può proseguire su un grafo diverso e diventa FAILED.
func TestApprovazioneGrafoCambiato(t *testing.T) {
	envApprovazioni(t)
	p := &pianoApprovazioni{}
	router, db := avviaApprovazioni(t, p)
	cfg := `{"title":"prima"}`
	wf := creaGrafoApprovazione(t, router, db, "ap-grafo", cfg)
	w := call(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), nil, operatore)
	var run dto.RunResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &run))
	require.Equal(t, model.RunWaiting, run.Status)

	w = call(router, http.MethodPut, fmt.Sprintf("/api/workflows/%d", wf.ID), dto.WorkflowUpdateRequest{
		Name: wf.Name, Nodes: grafoApprovazione(&wf, `{"title":"dopo"}`), Edges: archiApprovazione,
	}, operatore)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	ap := approvazioneDelRun(t, router, run.ID, operatore)
	code, body := decidi(router, ap.ID, "approve", operatore)
	require.Equal(t, http.StatusOK, code, body)
	fallito := aspettaRun(t, router, run.ID, model.RunFailed)
	assert.Contains(t, fallito.Error, "è cambiato")
	assert.Equal(t, 0, p.quante("ap-dopo"))

	// Cancellato il workflow, le sue richieste se ne vanno con i run.
	require.NoError(t, flow.NewService(db, pluginhost.NewRegistry()).Delete(wf.ID))
	var n int64
	require.NoError(t, db.Model(&model.Approval{}).Where("workflow_id = ?", wf.ID).Count(&n).Error)
	assert.Zero(t, n)
}
