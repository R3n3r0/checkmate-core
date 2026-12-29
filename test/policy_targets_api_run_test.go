package test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/flow"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAmbitiNeiRun: un nodo net:private di un workflow di team verso un host
// fuori dagli ambiti autorizzati parte in off (compatibilità) e in registra
// (con solo_registra nel run), non parte in applica; dentro un ambito parte,
// e il plugin riceve gli ambiti per netguard;
// i workflow comuni restano fuori; un ambito "*" vale per tutti i team; gli
// host che arrivano dal nodo a monte si controllano anche loro.
func TestAmbitiNeiRun(t *testing.T) {
	scan := &scanFinti{}
	router, db, idp, registry := oidcEnvCon(t, scan)
	// fd-sink, come fd-scan, non dichiara effetti: net:private.
	_, err := registry.Register((&ricevitore{}).runner())
	require.NoError(t, err)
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
	modo := func(team, m string) {
		t.Helper()
		manda(http.MethodPut, "/api/admin/policy/modes/"+team, map[string]string{"mode": m}, http.StatusOK)
	}
	// crea un workflow del team con i nodi dati; fd-scan non dichiara
	// effetti, quindi ha net:private dal default prudente.
	crea := func(nome, team string, nodi []dto.NodeCreateDTO, archi []dto.EdgeCreateDTO) uint {
		t.Helper()
		var wf dto.WorkflowResponse
		require.NoError(t, json.Unmarshal([]byte(manda(http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{Name: nome, Team: &team, Nodes: nodi, Edges: archi}, http.StatusCreated)), &wf))
		return wf.ID
	}
	unNodo := func(nome, team, host string) uint {
		return crea(nome, team, []dto.NodeCreateDTO{{Key: "s", Name: "scan", PluginID: "fd-scan@so", Config: json.RawMessage(fmt.Sprintf(`{"host":%q}`, host))}}, nil)
	}
	lancia := func(wf uint) []dto.NodeRunResponse {
		t.Helper()
		var r dto.RunResponse
		require.NoError(t, json.Unmarshal([]byte(manda(http.MethodPost, fmt.Sprintf("/api/workflows/%d/run", wf), nil, http.StatusOK)), &r))
		w := browser(router, http.MethodGet, fmt.Sprintf("/api/runs/%d", r.ID), "", ada, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		for _, nr := range r.NodeRuns {
			require.NotNil(t, nr.Policy, w.Body.String())
		}
		return r.NodeRuns
	}
	solo := func(wf uint) dto.NodeRunResponse {
		t.Helper()
		nr := lancia(wf)
		require.Len(t, nr, 1)
		return nr[0]
	}
	prevede := func(wf uint) dto.NodePolicyPreview {
		t.Helper()
		var out dto.WorkflowPolicyPreview
		require.NoError(t, json.Unmarshal([]byte(manda(http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", wf), nil, http.StatusOK)), &out))
		require.NotEmpty(t, out.Items)
		return out.Items[0]
	}

	fuoriA := unNodo("ambiti-fuori", "a", "10.9.9.9")
	dentroA := unNodo("ambiti-dentro", "a", "10.1.2.3")
	fuoriB := unNodo("ambiti-b", "b", "10.9.9.9")
	comune := unNodo("ambiti-comune", "", "10.9.9.9")
	manda(http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "rete a", "team": "a", "outcome": "consenti", "targets": []string{"10.1.0.0/16"}}, http.StatusCreated)

	// Off (nessuna modalità): compatibilità, come prima.
	nr := solo(fuoriA)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "compatibilita", nr.Policy.Regola)
	assert.False(t, nr.Policy.SoloRegistra)

	// Registra: il nodo gira, e il run dice che in applica sarebbe negato.
	modo("a", "registra")
	nr = solo(fuoriA)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "consenti", nr.Policy.Esito)
	assert.Equal(t, "bersagli:a", nr.Policy.Regola)
	assert.True(t, nr.Policy.SoloRegistra)
	assert.Equal(t, `solo registra: avrebbe negato: il bersaglio 10.9.9.9 non è negli ambiti autorizzati del team "a"`, nr.Policy.Motivo)
	var salvato model.NodeRun
	require.NoError(t, db.Where("node_id = ?", nr.NodeID).Order("id DESC").First(&salvato).Error)
	assert.Contains(t, salvato.Policy, `"solo_registra":true`)

	assert.Equal(t, "registra", nr.Policy.Netguard)
	assert.Equal(t, &plugincontract.NetScope{Mode: "registra", Targets: []string{"10.1.0.0/16"}}, scan.ultimoScope())

	// Applica: il nodo non parte, e la previsione dice lo stesso del run.
	modo("a", "applica")
	nr = solo(fuoriA)
	assert.Equal(t, model.RunFailed, nr.Status)
	assert.Equal(t, "nega", nr.Policy.Esito)
	assert.Equal(t, "bersagli:a", nr.Policy.Regola)
	assert.Equal(t, `il bersaglio 10.9.9.9 non è negli ambiti autorizzati del team "a"`, nr.Policy.Motivo)
	assert.Empty(t, nr.Policy.Netguard)
	p := prevede(fuoriA)
	assert.Equal(t, "nega", p.Esito)
	assert.Equal(t, flow.PrefissoPrevisione+nr.Policy.Motivo+flow.NotaIngressi, p.Motivo)

	// Dentro l'ambito: consentito, e il plugin riceve gli ambiti in
	// applica per le connessioni che decide da sé.
	nr = solo(dentroA)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "bersagli:a", nr.Policy.Regola)
	assert.Equal(t, "1 bersaglio negli ambiti autorizzati", nr.Policy.Motivo)
	assert.False(t, nr.Policy.SoloRegistra)
	assert.Equal(t, "applica", nr.Policy.Netguard)
	assert.Equal(t, &plugincontract.NetScope{Mode: "applica", Targets: []string{"10.1.0.0/16"}}, scan.ultimoScope())

	// Il default "*" in registra tocca b, non il workflow comune.
	modo("*", "registra")
	nr = solo(fuoriB)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "bersagli:b", nr.Policy.Regola)
	assert.True(t, nr.Policy.SoloRegistra)
	nr = solo(comune)
	assert.Equal(t, model.RunSuccess, nr.Status)
	assert.Equal(t, "compatibilita", nr.Policy.Regola)

	// Un ambito "*" vale per tutti i team.
	manda(http.MethodPost, "/api/admin/policy/rules", map[string]any{"name": "laboratorio", "team": "*", "outcome": "consenti", "targets": []string{"10.9.9.9"}}, http.StatusCreated)
	for _, wf := range []uint{fuoriA, fuoriB} {
		nr = solo(wf)
		assert.Equal(t, model.RunSuccess, nr.Status, nr.Policy.Motivo)
		assert.Equal(t, "consenti", nr.Policy.Esito)
		assert.False(t, nr.Policy.SoloRegistra)
	}

	// Gli host degli ingressi: il nodo a monte non ha bersagli, il nodo a
	// valle riceve un finding su un host fuori ambito e la decisione lo
	// registra (in registra).
	modo("a", "registra")
	scan.set(false, fnd("10.8.8.8", "k1", plugincontract.SeverityHigh, "porta aperta"))
	catena := crea("ambiti-ingressi", "a",
		[]dto.NodeCreateDTO{{Key: "s", Name: "monte", PluginID: "fd-scan@so"}, {Key: "v", Name: "valle", PluginID: "fd-sink@so"}},
		[]dto.EdgeCreateDTO{{FromKey: "s", FromPort: plugincontract.FindingsPort, ToKey: "v", ToPort: plugincontract.FindingsPort}})
	nodi := lancia(catena)
	require.Len(t, nodi, 2)
	per := map[string]dto.NodeRunResponse{}
	for _, n := range nodi {
		if n.Policy.SoloRegistra {
			per["valle"] = n
		} else {
			per["monte"] = n
		}
	}
	assert.Equal(t, "nessun bersaglio dichiarato nella config o negli ingressi", per["monte"].Policy.Motivo)
	assert.Equal(t, model.RunSuccess, per["valle"].Status)
	assert.Equal(t, "bersagli:a", per["valle"].Policy.Regola)
	assert.True(t, strings.Contains(per["valle"].Policy.Motivo, "10.8.8.8"), per["valle"].Policy.Motivo)
	// La previsione non vede gli ingressi.
	var out dto.WorkflowPolicyPreview
	require.NoError(t, json.Unmarshal([]byte(manda(http.MethodGet, fmt.Sprintf("/api/workflows/%d/policy", catena), nil, http.StatusOK)), &out))
	for _, it := range out.Items {
		assert.Equal(t, "consenti", it.Esito, it.NodeName)
		assert.True(t, strings.HasSuffix(it.Motivo, flow.NotaIngressi), it.Motivo)
	}
}
