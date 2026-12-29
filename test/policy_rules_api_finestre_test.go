package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	// I fusi come nel binario del server (main.go).
	_ "time/tzdata"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFinestrePolicyAPI (passo 7, caso 29): le finestre si validano con il
// fuso, tornano nel testo canonico, e una regola con finestre nega i nodi
// solo all'ora giusta; la previsione dice a che ora le ha valutate.
func TestFinestrePolicyAPI(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}
	scrivi := func(metodo, percorso string, body any) (int, regolaVista, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		w := browser(router, metodo, percorso, string(b), ada, sameOrigin)
		var v regolaVista
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v, w.Body.String()
	}
	venti := make([]string, 21)
	for k := range venti {
		venti[k] = fmt.Sprintf("lun %02d:00-%02d:30 UTC", k, k)
	}
	base := func(finestre ...string) map[string]any {
		return map[string]any{"name": "in orario", "team": "*", "effects": []string{"intrusive"}, "windows": finestre}
	}
	for nome, body := range map[string]map[string]any{
		"sintassi":         base("lun-ven 8-19 Europe/Rome"),
		"senza fuso":       base("lun-ven 08:00-19:00"),
		"fuso sconosciuto": base("lun-ven 08:00-19:00 Europe/Atlantide"),
		"troppe":           base(venti...),
		"su consenti":      {"name": "x", "team": "web", "outcome": "consenti", "targets": []string{"a.example.com"}, "windows": []string{"* 00:00-24:00 UTC"}},
		"outside da solo":  {"name": "x", "team": "*", "effects": []string{"intrusive"}, "outside_windows": true},
	} {
		code, _, body := scrivi(http.MethodPost, "/api/admin/policy/rules", body)
		assert.Equal(t, http.StatusBadRequest, code, nome)
		assert.Contains(t, body, "regola non valida", nome)
	}
	_, _, body := scrivi(http.MethodPost, "/api/admin/policy/rules", base("lun-ven 08:00-19:00 Europe/Atlantide"))
	assert.Contains(t, body, "Europe/Atlantide")

	code, v, body := scrivi(http.MethodPost, "/api/admin/policy/rules", base("Mon-Fri 08:00-19:00 Europe/Rome", "sab,dom 00:00-24:00 Europe/Rome"))
	require.Equal(t, http.StatusCreated, code, body)
	assert.Equal(t, []string{"lun-ven 08:00-19:00 Europe/Rome", "sab,dom 00:00-24:00 Europe/Rome"}, v.Windows)
	assert.False(t, v.Outside)
	w := browser(router, http.MethodGet, "/api/admin/policy/rules", "", ada, nil)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"windows":["lun-ven 08:00-19:00 Europe/Rome","sab,dom 00:00-24:00 Europe/Rome"]`)
	assert.Contains(t, w.Body.String(), `"outside_windows":false`)

	team := "a"
	b, _ := json.Marshal(dto.WorkflowCreateRequest{Name: "finestre", Team: &team, Nodes: []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so"}}})
	w = browser(router, http.MethodPost, "/api/workflows", string(b), ada, sameOrigin)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var wf dto.WorkflowResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &wf))
	lancia := func() dto.NodeRunResponse {
		t.Helper()
		w := browser(router, http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf.ID), "", ada, sameOrigin)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		w = browser(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", r.ID), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.Len(t, r.NodeRuns, 1)
		require.NotNil(t, r.NodeRuns[0].Policy, w.Body.String())
		return r.NodeRuns[0]
	}
	prevede := func() dto.NodePolicyPreview {
		t.Helper()
		w := browser(router, http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wf.ID), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var out dto.WorkflowPolicyPreview
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		require.Len(t, out.Items, 1)
		return out.Items[0]
	}

	// Una finestra che copre sempre: il nodo è negato, con la finestra nel
	// motivo; fuori da quella finestra non lo è mai. Il server usa l'ora
	// vera: le finestre che dipendono dall'ora si provano nei package con
	// un orologio finto.
	code, v, body = scrivi(http.MethodPut, "/api/admin/policy/rules/"+v.ID, base("* 00:00-24:00 UTC"))
	require.Equal(t, http.StatusOK, code, body)
	nr := lancia()
	assert.Equal(t, model.RunFailed, nr.Status)
	assert.Equal(t, v.ID, nr.Policy.Regola)
	assert.Equal(t, `la regola "in orario" nega l'effetto intrusive (finestra * 00:00-24:00 UTC)`, nr.Policy.Motivo)
	p := prevede()
	assert.Equal(t, "nega", p.Esito)
	assert.True(t, strings.HasPrefix(p.Motivo, flow.PrefissoPrevisione+nr.Policy.Motivo+" (finestre valutate alle "), p.Motivo)

	fuori := base("* 00:00-24:00 UTC")
	fuori["outside_windows"] = true
	code, v, body = scrivi(http.MethodPut, "/api/admin/policy/rules/"+v.ID, fuori)
	require.Equal(t, http.StatusOK, code, body)
	assert.True(t, v.Outside)
	nr = lancia()
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "compatibilita", nr.Policy.Regola)
	assert.Contains(t, prevede().Motivo, "finestre valutate alle ")
}
