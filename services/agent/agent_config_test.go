package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudwego/eino/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/plugincontract"
)

// Validazione della config.
func TestValidazioneConfig(t *testing.T) {
	e := nuovoAgente(t, &registroFinto{}, &copione{})
	casi := map[string]struct {
		cfg  map[string]any
		dice string
	}{
		"strumento sconosciuto": {cfgBase("nmap-scan@subprocess"), "non è installato"},
		"targets mancante":      {map[string]any{"objective": "x", "allowed_tools": []string{idTLS}}, "targets è obbligatorio"},
		"targets vuoto":         {map[string]any{"objective": "x", "allowed_tools": []string{idTLS}, "targets": "  \n# solo commenti"}, "targets è obbligatorio"},
		"senza strumenti":       {map[string]any{"objective": "x", "targets": "example.com"}, "allowed_tools è obbligatorio"},
		"jolly":                 {cfgBase("*"), "niente caratteri jolly"},
		"se stesso":             {cfgBase(ID), "se stesso"},
		"altro llm":             {cfgBase(idLLM), "nodo llm"},
		"alert":                 {cfgBase(idAlert), "categoria"},
		"transform":             {cfgBase(idCSV), "categoria"},
		"senza destinazione":    {cfgBase(idKEV), "parametro di destinazione"},
		"objective mancante":    {map[string]any{"allowed_tools": []string{idTLS}, "targets": "example.com"}, "objective è obbligatorio"},
		"rete troppo ampia":     {map[string]any{"objective": "x", "allowed_tools": []string{idTLS}, "targets": "10.0.0.0/8"}, "troppo ampia"},
		"metadata":              {map[string]any{"objective": "x", "allowed_tools": []string{idTLS}, "targets": "169.254.169.254"}, "link-local"},
		"max_steps":             {merge(cfgBase(idTLS), "max_steps", 26), "max_steps"},
		"max_tool_calls":        {merge(cfgBase(idTLS), "max_tool_calls", 31), "max_tool_calls"},
		"timeout":               {merge(cfgBase(idTLS), "timeout_s", 601), "timeout_s"},
		"provider":              {merge(cfgBase(idTLS), "provider", "gemini"), "provider"},
		"provider anthropic":    {merge(cfgBase(idTLS), "provider", "anthropic"), "non è più supportato"},
		"campo sconosciuto":     {merge(cfgBase(idTLS), "base_url", "https://evil.example"), "unknown field"},
	}
	for nome, cs := range casi {
		t.Run(nome, func(t *testing.T) {
			err := e.ValidaConfig(ID, cfgJSON(t, cs.cfg))
			require.Error(t, err)
			assert.Contains(t, err.Error(), cs.dice)
			_, err = e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cs.cfg)})
			require.Error(t, err, "anche al run")
		})
	}
	// Una config buona, con targets come lista.
	ok := cfgBase(idTLS, idHeaders, idDNS)
	ok["targets"] = []string{"example.com", "*.example.com"}
	require.NoError(t, e.ValidaConfig(ID, cfgJSON(t, ok)))
	// Gli altri plugin non vengono validati qui.
	require.NoError(t, e.ValidaConfig(idTLS, json.RawMessage(`{"qualunque":1}`)))
}

func merge(m map[string]any, k string, v any) map[string]any {
	m[k] = v
	return m
}

// Argomenti: proprietà bloccate o sconosciute, bersagli mancanti, segreti
// redatti nella traccia.
func TestArgomenti(t *testing.T) {
	reg := &registroFinto{}
	c := &copione{passi: []passoCopione{
		chiamaTool(
			[2]string{toolTLS, `{"host":"example.com","host_path":"x"}`},
			[2]string{toolTLS, `{"port":443}`},
			[2]string{toolDNS, `{"domain":"example.com","resolver":"8.8.8.8:53"}`},
			[2]string{toolTLS, `non json`},
			[2]string{"agent_builtin", `{}`},
			[2]string{toolDNS, `{"domain":["example.com","evil.com"]}`},
			[2]string{toolDNS, `{"domain":"example.com"}`},
		),
		risposta("ok"),
	}}
	e := nuovoAgente(t, reg, c)
	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS, idDNS))})
	require.NoError(t, err)
	tr := traccia(t, out)
	stati := []string{}
	for _, p := range tr.Steps {
		stati = append(stati, p.Status)
	}
	// Lo strumento inesistente non passa da chiama: lo gestisce Eino.
	assert.Equal(t, []string{EsitoRifiutato, EsitoRifiutato, EsitoRifiutato, EsitoRifiutato, EsitoRifiutato, EsitoOK}, stati)
	assert.Contains(t, tr.Steps[0].Error, "host_path")
	assert.Contains(t, tr.Steps[1].Error, "nessuna destinazione")
	assert.Contains(t, tr.Steps[2].Error, "8.8.8.8:53")
	assert.Len(t, reg.elenco(), 1)
	assert.Contains(t, ultimoMessaggioToolPerNome(c.visti[1], "agent_builtin"), "non esiste")

	assert.Equal(t, map[string]any{"user": "a", "password": "[redatto]", "nested": map[string]any{"api_token": "[redatto]"}},
		redigi(map[string]any{"user": "a", "password": "p", "nested": map[string]any{"api_token": "t"}}))
}

func ultimoMessaggioToolPerNome(in []*schema.Message, nome string) string {
	ids := map[string]bool{}
	for _, m := range in {
		for _, tc := range m.ToolCalls {
			if tc.Function.Name == nome {
				ids[tc.ID] = true
			}
		}
	}
	for _, m := range in {
		if m.Role == schema.Tool && ids[m.ToolCallID] {
			return m.Content
		}
	}
	return ""
}

// Troncamento deterministico delle uscite.
func TestTroncamento(t *testing.T) {
	grande := strings.Repeat("à", 20000) // 40000 byte
	a := tronca(grande, maxUscitaModello)
	b := tronca(grande, maxUscitaModello)
	assert.Equal(t, a, b)
	assert.LessOrEqual(t, len(a), maxUscitaModello+64)
	assert.Contains(t, a, "[troncato: 16384 di 40000 byte]")
	assert.Equal(t, "corto", tronca("corto", 10))
	assert.Equal(t, "tls-check_subprocess", nomeTool("tls-check@subprocess", map[string]bool{}))
	usati := map[string]bool{"a_b": true}
	assert.Equal(t, "a_b_2", nomeTool("a@b", usati))
}

// Il nodo compare nell'elenco dei plugin con il suo manifest, e il resto
// passa al registry.
func TestManifestNellElenco(t *testing.T) {
	reg := &registroFinto{}
	e := New(reg)
	var trovato bool
	lista := e.List()
	for i, en := range lista {
		if i > 0 {
			assert.Less(t, lista[i-1].ID, en.ID, "ordinati per ID")
		}
		if en.ID == ID {
			trovato = true
			assert.Equal(t, plugincontract.CategoryLLM, en.Manifest.Category)
			assert.Equal(t, RuntimeBuiltin, en.Runtime)
		}
	}
	assert.True(t, trovato)
	assert.Len(t, lista, len(manifestFinti)+1)

	m, ok := e.ManifestOf(ID)
	require.True(t, ok)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(m.ConfigSchema, &schema))
	props := schema["properties"].(map[string]any)
	assert.Equal(t, "plugin-multiselect", props["allowed_tools"].(map[string]any)["x-ui"])
	assert.Equal(t, "textarea", props["targets"].(map[string]any)["format"])
	assert.ElementsMatch(t, []any{"objective", "allowed_tools", "targets"}, schema["required"])
	var porte []string
	for _, p := range m.Outputs {
		porte = append(porte, p.Name)
	}
	assert.Equal(t, []string{PortReport, PortResult, plugincontract.FindingsPort, PortAgentFindings}, porte)

	_, ok = e.Get(ID)
	assert.True(t, ok)
	_, ok = e.ManifestOf(idTLS)
	assert.True(t, ok)
	_, err := e.Execute(context.Background(), idTLS, plugincontract.Input{})
	require.NoError(t, err)
	assert.Len(t, reg.elenco(), 1, "gli altri ID passano al registry")
}
