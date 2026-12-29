package test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/agent"
)

// Il nodo agente compare in GET /api/plugins con il suo manifest, accanto ai
// plugin del registry, e un workflow con una config dell'agente non valida
// viene rifiutato al salvataggio.
func TestAgentNellElencoPlugin(t *testing.T) {
	router, _, _ := setupFindingsRouter(t, &scanFinti{})

	w := call(router, http.MethodGet, "/api/plugins", nil, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var lista []pluginhost.Entry
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &lista))
	ids := map[string]pluginhost.Entry{}
	for _, e := range lista {
		ids[e.ID] = e
	}
	require.Contains(t, ids, agent.ID)
	assert.Contains(t, ids, "fd-scan@so")
	m := ids[agent.ID].Manifest
	assert.Equal(t, "llm", string(m.Category))
	assert.Equal(t, "agent", m.UI.Type)
	assert.Contains(t, string(m.ConfigSchema), "plugin-multiselect")

	// fd-scan non ha categoria né parametri di destinazione: non è uno
	// strumento ammesso.
	for nome, cfg := range map[string]map[string]any{
		"strumento sconosciuto": {"objective": "x", "allowed_tools": []string{"nessuno@subprocess"}, "targets": "example.com"},
		"targets mancante":      {"objective": "x", "allowed_tools": []string{"fd-scan@so"}},
		"strumento non ammesso": {"objective": "x", "allowed_tools": []string{"fd-scan@so"}, "targets": "example.com"},
	} {
		raw, _ := json.Marshal(cfg)
		w = call(router, http.MethodPost, "/api/workflows", dto.WorkflowCreateRequest{
			Name:  "agente-" + nome,
			Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "agente", PluginID: agent.ID, Config: raw}},
		}, nil)
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", nome, w.Body.String())
	}
}
