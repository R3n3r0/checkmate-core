package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
)

const (
	toolTLS     = "tls-check_subprocess"
	toolHeaders = "http-headers_subprocess"
	toolDNS     = "dns-mail_subprocess"
)

func cfgBase(tools ...string) map[string]any {
	return map[string]any{
		"objective":     "valuta l'esposizione web di example.com",
		"allowed_tools": tools,
		"targets":       "example.com",
	}
}

// Il flusso completo: il modello chiama due strumenti, legge le uscite e
// risponde. Le chiamate arrivano al registry con gli argomenti del modello,
// la traccia le registra, i finding escono deduplicati su findings perché la
// copertura è completa.
func TestFlussoStrumenti(t *testing.T) {
	tlsF := plugincontract.Finding{Asset: "example.com", Kind: "tls-certificate", Key: "expiry", Severity: "medium", Title: "Certificato in scadenza"}
	hdrF := plugincontract.Finding{Asset: "https://example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "low", Title: "HSTS mancante"}
	reg := &registroFinto{esegui: func(_ context.Context, id string, _ map[string]any) (plugincontract.Output, error) {
		if id == idTLS {
			return findingOut(tlsF), nil
		}
		// Lo stesso finding due volte: l'agente lo emette una volta sola.
		return findingOut(hdrF, hdrF), nil
	}}
	c := &copione{passi: []passoCopione{
		chiamaTool([2]string{toolTLS, `{"host":"example.com","port":443}`}),
		chiamaTool([2]string{toolHeaders, `{"url":"https://example.com/"}`}),
		risposta("Certificato in scadenza (medium) e HSTS mancante (low)."),
	}}
	e := nuovoAgente(t, reg, c)

	out, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS, idHeaders))})
	require.NoError(t, err)

	assert.Equal(t, "Certificato in scadenza (medium) e HSTS mancante (low).", out.Data[PortReport])
	chiamate := reg.elenco()
	require.Len(t, chiamate, 2)
	assert.Equal(t, idTLS, chiamate[0].ID)
	assert.Equal(t, "example.com", chiamate[0].Config["host"])
	assert.Equal(t, float64(443), chiamate[0].Config["port"])
	assert.Equal(t, idHeaders, chiamate[1].ID)

	tr := traccia(t, out)
	assert.Equal(t, FineCompletato, tr.Stopped)
	assert.Equal(t, 3, tr.ModelCalls)
	assert.Zero(t, c.stream, "l'agente ReAct invocato con Generate non usa Stream")
	assert.Equal(t, 2, tr.ToolCalls)
	require.Len(t, tr.Steps, 2)
	assert.Equal(t, EsitoOK, tr.Steps[0].Status)
	assert.Equal(t, toolTLS, tr.Steps[0].ToolName)
	assert.True(t, tr.Steps[0].Looked)
	assert.Equal(t, 1, tr.Steps[0].Findings)
	assert.Equal(t, 1, tr.Steps[1].Findings, "deduplicati per fingerprint")
	assert.True(t, tr.Coverage.Complete)

	assert.Equal(t, plugincontract.FindingsPort, tr.FindingPort)
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	require.True(t, ok, "copertura completa: i finding stanno su findings")
	assert.Len(t, lista, 2)
	_, altra := out.Data[PortAgentFindings]
	assert.False(t, altra)

	// Gli strumenti dati al modello: nome dal plugin ID, schema dal manifest
	// senza le proprietà *_path, con additionalProperties false.
	require.Len(t, c.strument, 2)
	info := c.strument[0]
	assert.Equal(t, toolTLS, info.Name)
	assert.Contains(t, info.Desc, "Verifica TLS.")
	js, err := info.ParamsOneOf.ToJSONSchema()
	require.NoError(t, err)
	raw, _ := json.Marshal(js)
	assert.Contains(t, string(raw), `"host"`)
	assert.Contains(t, string(raw), `"additionalProperties":false`)
	assert.NotContains(t, string(raw), "host_path")
	assert.Contains(t, string(raw), "SOLO destinazioni autorizzate: example.com")
}

// Destinazioni dentro e fuori dal perimetro.
func TestPerimetro(t *testing.T) {
	per, err := ParsePerimetro(splitVoci("example.com\n*.svc.example.com, 203.0.113.10\n198.51.100.0/24\n2001:db8::/120"))
	require.NoError(t, err)

	dentro := []string{
		"example.com", "EXAMPLE.com.", "https://example.com/login", "example.com:8443", "http://example.com:80/x?y=1",
		"example.com/percorso", "api.svc.example.com", "203.0.113.10", "203.0.113.10:22",
		"198.51.100.7", "198.51.100.0/28", "[2001:db8::5]:443", "2001:db8::ff",
	}
	for _, v := range dentro {
		d, err := estraiDestinazione(v, policy.TipoHost)
		require.NoError(t, err, v)
		_, ok := per.Ammette(d)
		assert.True(t, ok, "dovrebbe essere ammessa: %s", v)
	}
	fuori := []string{
		"www.example.com", "example.org", "evil.com", "example.com.evil.com", "https://evil.com/?h=example.com",
		"https://example.com@evil.com/", "svc.example.com", "169.254.169.254", "http://169.254.169.254/latest/meta-data",
		"203.0.113.11", "198.51.100.0/16", "10.0.0.1", "[2001:db8::1:0]:443", "localhost", "::1",
	}
	for _, v := range fuori {
		d, err := estraiDestinazione(v, policy.TipoHost)
		if err != nil {
			continue // non interpretabile: rifiutata comunque
		}
		_, ok := per.Ammette(d)
		assert.False(t, ok, "dovrebbe essere rifiutata: %s", v)
	}

	for _, v := range []string{"0.0.0.0/0", "10.0.0.0/8", "169.254.169.254", "169.254.0.0/16", "fe80::1", "*.com", "exa mple.com", "http://x"} {
		_, err := ParsePerimetro([]string{v})
		assert.Error(t, err, "voce di perimetro non valida: %s", v)
	}
}
