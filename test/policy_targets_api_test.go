package test

import (
	"encoding/json"
	"net/http"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// ambitoVista è una regola consenti come la ritorna l'API.
type ambitoVista struct {
	regolaVista
	Targets []string `json:"targets"`
}

// modalitaVista è una modalità come la ritorna l'API.
type modalitaVista struct {
	Team      string `json:"team"`
	Mode      string `json:"mode"`
	UpdatedBy string `json:"updated_by"`
}

// senzaModalita toglie le modalità del controllo dei bersagli a fine test,
// come senzaRegole: una modalità rimasta accesa fermerebbe i nodi degli
// altri test.
func senzaModalita(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, db.Where("1 = 1").Delete(&model.PolicyTargetMode{}).Error)
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.PolicyTargetMode{}) })
}

// TestAmbitiEModalitaAPI: gli ambiti autorizzati sono regole "consenti" con
// targets, le modalità si scrivono per team o per "*"; tutto solo
// dall'amministratore e nell'audit log.
func TestAmbitiEModalitaAPI(t *testing.T) {
	router, db, idp := oidcEnv(t)
	senzaRegole(t, db)
	senzaModalita(t, db)
	idp.setUser("ada", "ada@example.com", "cm-admin")
	ada := []*http.Cookie{login(t, router)}
	idp.setUser("oscar", "oscar@example.com", "cm-op")
	oscar := []*http.Cookie{login(t, router)}
	idp.setUser("vera", "vera@example.com", "cm-view")
	vera := []*http.Cookie{login(t, router)}

	manda := func(cookie []*http.Cookie, metodo, percorso string, body any) (int, string) {
		t.Helper()
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		w := browser(router, metodo, percorso, string(b), cookie, sameOrigin)
		return w.Code, w.Body.String()
	}
	ambito := map[string]any{"name": "rete web", "team": "web", "outcome": "consenti", "targets": []string{"*.web.example.com", "203.0.113.7/24", "203.0.113.0/24"}}

	// Solo l'amministratore.
	for nome, c := range map[string][]*http.Cookie{"operatore": oscar, "viewer": vera} {
		code, _ := manda(c, http.MethodPost, "/api/admin/policy/rules", ambito)
		assert.Equal(t, http.StatusForbidden, code, nome)
		code, _ = manda(c, http.MethodGet, "/api/admin/policy/modes", nil)
		assert.Equal(t, http.StatusForbidden, code, nome)
		code, _ = manda(c, http.MethodPut, "/api/admin/policy/modes/web", map[string]string{"mode": "applica"})
		assert.Equal(t, http.StatusForbidden, code, nome)
		code, _ = manda(c, http.MethodDelete, "/api/admin/policy/modes/web", nil)
		assert.Equal(t, http.StatusForbidden, code, nome)
	}
	assert.Equal(t, http.StatusUnauthorized, call(router, http.MethodGet, "/api/admin/policy/modes", nil, map[string]string{"Authorization": "Bearer sso-op"}).Code)

	// Validazione degli ambiti.
	for nome, body := range map[string]map[string]any{
		"senza targets":    {"name": "x", "team": "web", "outcome": "consenti"},
		"tutti":            {"name": "x", "team": "web", "outcome": "consenti", "targets": []string{"*"}},
		"rete ampia":       {"name": "x", "team": "web", "outcome": "consenti", "targets": []string{"10.0.0.0/8"}},
		"nome non valido":  {"name": "x", "team": "web", "outcome": "consenti", "targets": []string{"a b"}},
		"con effetti":      {"name": "x", "team": "web", "outcome": "consenti", "targets": []string{"a.example"}, "effects": []string{"net:private"}},
		"con tranne":       {"name": "x", "team": "*", "outcome": "consenti", "targets": []string{"a.example"}, "except_teams": []string{"b"}},
		"nega con targets": {"name": "x", "team": "*", "effects": []string{"intrusive"}, "targets": []string{"a.example"}},
	} {
		code, body := manda(ada, http.MethodPost, "/api/admin/policy/rules", body)
		assert.Equal(t, http.StatusBadRequest, code, nome)
		assert.Contains(t, body, "regola non valida", nome)
	}

	// CRUD di un ambito: i targets normalizzati, senza doppioni, in ordine.
	code, body := manda(ada, http.MethodPost, "/api/admin/policy/rules", ambito)
	require.Equal(t, http.StatusCreated, code, body)
	var v ambitoVista
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	assert.Equal(t, "consenti", v.Outcome)
	assert.Equal(t, []string{"*.web.example.com", "203.0.113.0/24"}, v.Targets)
	ambito["targets"] = []string{"10.20.0.0/16"}
	code, body = manda(ada, http.MethodPut, "/api/admin/policy/rules/"+v.ID, ambito)
	require.Equal(t, http.StatusOK, code, body)
	w := browser(router, http.MethodGet, "/api/admin/policy/rules", "", ada, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var lista struct {
		Items []ambitoVista `json:"items"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &lista))
	require.Len(t, lista.Items, 1)
	assert.Equal(t, []string{"10.20.0.0/16"}, lista.Items[0].Targets)
	code, _ = manda(ada, http.MethodDelete, "/api/admin/policy/rules/"+v.ID, nil)
	assert.Equal(t, http.StatusNoContent, code)

	// Modalità: validazione, scrittura, elenco, cancellazione.
	for nome, c := range map[string]struct {
		team string
		body any
	}{
		"modo ignoto":     {"web", map[string]string{"mode": "forse"}},
		"modo vuoto":      {"web", map[string]string{}},
		"team non valido": {"Team%20A", map[string]string{"mode": "applica"}},
		"body non json":   {"web", "x"},
	} {
		code, body := manda(ada, http.MethodPut, "/api/admin/policy/modes/"+c.team, c.body)
		assert.Equal(t, http.StatusBadRequest, code, nome+": "+body)
	}
	// "applica" si sceglie di nuovo dal passo 6b (policystore.ApplicaDisponibile).
	code, body = manda(ada, http.MethodPut, "/api/admin/policy/modes/web", map[string]string{"mode": "applica"})
	require.Equal(t, http.StatusOK, code, body)
	code, body = manda(ada, http.MethodPut, "/api/admin/policy/modes/*", map[string]string{"mode": "registra"})
	require.Equal(t, http.StatusOK, code, body)
	code, body = manda(ada, http.MethodPut, "/api/admin/policy/modes/web", map[string]string{"mode": "registra"})
	require.Equal(t, http.StatusOK, code, body)
	var m modalitaVista
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	assert.Equal(t, modalitaVista{Team: "web", Mode: "registra", UpdatedBy: "ada@example.com"}, m)
	code, body = manda(ada, http.MethodPut, "/api/admin/policy/modes/web", map[string]string{"mode": "off"})
	require.Equal(t, http.StatusOK, code, body)
	w = browser(router, http.MethodGet, "/api/admin/policy/modes", "", ada, nil)
	require.Equal(t, http.StatusOK, w.Code)
	var modi struct {
		Items              []modalitaVista `json:"items"`
		ApplicaDisponibile *bool           `json:"applica_disponibile"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &modi))
	assert.Equal(t, []modalitaVista{{"*", "registra", "ada@example.com"}, {"web", "off", "ada@example.com"}}, modi.Items)
	require.NotNil(t, modi.ApplicaDisponibile)
	assert.True(t, *modi.ApplicaDisponibile)
	code, _ = manda(ada, http.MethodDelete, "/api/admin/policy/modes/web", nil)
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = manda(ada, http.MethodDelete, "/api/admin/policy/modes/web", nil)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = manda(ada, http.MethodDelete, "/api/admin/policy/modes/*", nil)
	assert.Equal(t, http.StatusNoContent, code)

	// Audit: le scritture delle modalità, con l'attore.
	for _, atteso := range []struct {
		metodo string
		stato  int
	}{{http.MethodPut, http.StatusOK}, {http.MethodDelete, http.StatusNoContent}, {http.MethodPut, http.StatusForbidden}} {
		var ev model.AuditEvent
		require.NoError(t, db.Where("method = ? AND path LIKE ? AND status = ?", atteso.metodo, "/api/admin/policy/modes/%", atteso.stato).Order("id DESC").First(&ev).Error, atteso.metodo)
		if atteso.stato != http.StatusForbidden {
			assert.Equal(t, "ada@example.com", ev.Actor, atteso.metodo)
		}
	}
}
