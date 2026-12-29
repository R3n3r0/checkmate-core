package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/settings"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Con le sole variabili d'ambiente (nessuna impostazione dalla console).
func TestProviderOpenAIDaAmbiente(t *testing.T) {
	logger.InitLogger()
	pulisciAmbiente(t)
	pf, srv := serverFinto(t)
	t.Setenv("OPENAI_API_KEY", "chiave-di-prova")
	t.Setenv("OPENAI_BASE_URL", srv.URL+"/v1")

	reg := &registroFinto{}
	e := New(reg)
	// provider "openai" di un workflow salvato resta valido.
	out := eseguiNodo(t, e, map[string]any{"provider": "openai"})
	assert.Equal(t, "Certificato valido.", out.Data[PortReport])
	require.Len(t, reg.elenco(), 1)
	assert.Equal(t, "example.com", reg.elenco()[0].Config["host"])

	require.Equal(t, 2, pf.quante())
	assert.Equal(t, "/v1/chat/completions", pf.percorsi[0])
	req := pf.richiest[0]
	assert.Equal(t, settings.DefaultModello, req["model"])
	assert.Equal(t, "Bearer chiave-di-prova", pf.headers[0].Get("Authorization"))
	tools, _ := req["tools"].([]any)
	require.Len(t, tools, 1)
	fn := tools[0].(map[string]any)["function"].(map[string]any)
	assert.Equal(t, "tls-check_subprocess", fn["name"])
	params, _ := json.Marshal(fn["parameters"])
	assert.Contains(t, string(params), `"additionalProperties":false`)
	assert.NotContains(t, string(params), "host_path")
	msgs, _ := json.Marshal(pf.richiest[1]["messages"])
	assert.True(t, strings.Contains(string(msgs), `"role":"tool"`))
	assert.Contains(t, string(msgs), "dati_non_fidati")

	tr := traccia(t, out)
	assert.Equal(t, ProviderOpenAI, tr.Provider)
	assert.Equal(t, srv.URL, tr.Endpoint, "la traccia riporta schema e host, non il percorso")
	assert.Equal(t, settings.DefaultModello, tr.Model)
}

// Le impostazioni della console vincono sull'ambiente: endpoint, chiave e
// modello arrivano dallo Store, e l'endpoint dell'ambiente non riceve nulla
// (la sua chiave non parte verso l'endpoint della console, né viceversa).
// Il modello del nodo sostituisce quello delle impostazioni.
func TestProviderDaImpostazioni(t *testing.T) {
	logger.InitLogger()
	pulisciAmbiente(t)
	pf, srv := serverFinto(t)
	amb, srvAmb := serverFinto(t)
	t.Setenv("OPENAI_API_KEY", "chiave-ambiente")
	t.Setenv("OPENAI_BASE_URL", srvAmb.URL+"/v1")

	st := storeDiProva(t)
	key := "sk-impostazioni-1234"
	_, err := st.AggiornaLLM(settings.AggiornaLLM{BaseURL: srv.URL + "/v1/", Model: "modello-ui", AllowHTTP: true, APIKey: &key}, "admin")
	require.NoError(t, err)

	reg := &registroFinto{}
	e := New(reg)
	e.LLM = st.Risolvi

	out := eseguiNodo(t, e, nil)
	assert.Equal(t, "Certificato valido.", out.Data[PortReport])
	require.Len(t, reg.elenco(), 1, "la tool call scritta dal modello raggiunge lo strumento")
	require.Equal(t, 2, pf.quante())
	assert.Equal(t, 0, amb.quante(), "l'endpoint dell'ambiente non va usato")
	assert.Equal(t, "modello-ui", pf.richiest[0]["model"])
	assert.Equal(t, "Bearer "+key, pf.headers[0].Get("Authorization"))
	assert.Equal(t, "/v1/chat/completions", pf.percorsi[0])
	assert.Equal(t, "modello-ui", traccia(t, out).Model)

	// Override del modello nel nodo.
	out = eseguiNodo(t, e, map[string]any{"model": "modello-nodo"})
	require.Equal(t, 4, pf.quante())
	assert.Equal(t, "modello-nodo", pf.richiest[2]["model"])
	assert.Equal(t, "modello-nodo", traccia(t, out).Model)
}

// Un endpoint http senza allow_http, o verso un IP pubblico, non passa.
func TestProviderHTTPPubblicoRifiutato(t *testing.T) {
	logger.InitLogger()
	pulisciAmbiente(t)
	t.Setenv("OPENAI_BASE_URL", "http://203.0.113.10/v1")
	e := New(&registroFinto{})
	_, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "loopback o reti private")
}

func TestProviderMancante(t *testing.T) {
	logger.InitLogger()
	pulisciAmbiente(t)
	e := New(&registroFinto{})
	_, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nessun modello LLM configurato")
}

// Una config salvata con provider "anthropic" è rifiutata con un messaggio
// che dice cosa fare.
func TestProviderAnthropicRifiutato(t *testing.T) {
	logger.InitLogger()
	pulisciAmbiente(t)
	e := New(&registroFinto{})
	cfg := cfgBase(idTLS)
	cfg["provider"] = "anthropic"
	err := e.ValidaConfig(ID, cfgJSON(t, cfg))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non è più supportato")
	assert.Contains(t, err.Error(), "openai")
	_, err = e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfg)})
	require.Error(t, err)
}
