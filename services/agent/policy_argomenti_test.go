package agent

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verificaArgomenti dà i bersagli normalizzati: l'host di una URL, la rete
// di un CIDR, il dominio di un indirizzo email.
func TestBersagliDegliArgomenti(t *testing.T) {
	per, err := ParsePerimetro([]string{"example.com", "10.0.0.0/16", "*.example.org"})
	require.NoError(t, err)
	props := []proprietaStrumento{{Nome: "host"}, {Nome: "cidr"}, {Nome: "email"}}
	props[2].Dichiarati = map[string]string{"email": "email"}
	es, err := verificaArgomenti(map[string]any{"host": "https://Example.com:443/x", "cidr": "10.0.1.7/24", "email": "chi@a.example.org"}, props, per)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"10.0.1.0/24", "example.com", "a.example.org"}, es.Bersagli)
}

// Casi 1, 3 e 5 della review nell'agente: il perimetro legge le
// destinazioni con policy.BersaglioDi, come il controllo dei bersagli.
// Prima "ok.example.com:1@evil.com" era un indirizzo email di evil.com
// (fuori), ma "ok.example.com/16" era ok.example.com e un'immagine non era
// un bersaglio.
func TestDestinazioniAmbigueNelPerimetro(t *testing.T) {
	per, err := ParsePerimetro([]string{"ok.example.com", "*.example.com", "10.1.0.0/24"})
	require.NoError(t, err)
	props := []proprietaStrumento{{Nome: "host"}, {Nome: "url"}, {Nome: "image"}, {Nome: "registry"}, {Nome: "origins", Dichiarati: map[string]string{"origins": "host"}}, {Nome: "email", Dichiarati: map[string]string{"email": "email"}}}
	for _, args := range []map[string]any{
		{"url": "ok.example.com:1@evil.com"},
		{"url": "ok.example.com@evil.com"},
		{"host": "ok.example.com/16"},
		{"host": "10.0.0.*"},
		{"host": "workflow"},
		{"host": "10.1.0.5%eth0"},
		{"host": "2130706433"},
		{"url": "http://evil.com:abc/"},
		{"image": "evil.example/app:1"},
		{"image": "nginx"},
		{"registry": "https://evil.example/v2/"},
		{"origins": []any{"10.1.0.5", "192.0.2.7"}},
		{"host": "chi@ok.example.com"},
	} {
		_, err := verificaArgomenti(args, props, per)
		assert.Error(t, err, "%v", args)
	}
	es, err := verificaArgomenti(map[string]any{
		"host":     []any{"ok.example.com", "10.1.0.5", "10.1.0.0/28", "a.example.com:443", "ldaps://dc.example.com"},
		"url":      "https://ok.example.com:8443/x",
		"image":    "reg.example.com/team/app:1.0",
		"registry": "reg.example.com",
		"email":    "chi@posta.example.com",
	}, props, per)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"ok.example.com", "10.1.0.5", "10.1.0.0/28", "a.example.com", "dc.example.com", "ok.example.com", "reg.example.com", "reg.example.com", "posta.example.com"}, es.Bersagli)
}

// Le chiavi degli argomenti prendono i nomi dello schema del plugin prima
// del perimetro e della policy (nodo.ChiaviCanoniche): "hoſt" arriva al
// plugin come host, e la policy lo vede come bersaglio. Una chiave doppia,
// o una bloccata scritta in un altro modo, è rifiutata senza chiamare il
// plugin.
func TestChiaviCanonicheDegliArgomenti(t *testing.T) {
	ambito, err := policy.ParseModello("altro.example", policy.OpzioniPerimetro)
	require.NoError(t, err)
	reg := &registroFinto{}
	c := &copione{passi: []passoCopione{
		chiamaTool([2]string{toolTLS, "{\"hoſt\":\"example.com\"}"}),
		chiamaTool([2]string{toolTLS, "{\"host\":\"example.com\",\"HOST\":\"altro.example\"}"}),
		chiamaTool([2]string{toolTLS, "{\"host\":\"example.com\",\"HOST_PATH\":\"x\"}"}),
		risposta("fatto"),
	}}
	e := nuovoAgente(t, reg, c)
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{ambito}}).
			ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaRegistra})
	}
	out, err := e.Execute(contestoDelRun("rosso"), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.NoError(t, err)
	passi := traccia(t, out).Steps
	require.Len(t, passi, 3)
	assert.Equal(t, EsitoOK, passi[0].Status)
	assert.Equal(t, []string{"example.com"}, passi[0].Targets)
	require.NotNil(t, passi[0].Policy)
	assert.Contains(t, passi[0].Policy.Motivo, "il bersaglio example.com non è negli ambiti autorizzati")
	require.Len(t, reg.elenco(), 1)
	assert.Equal(t, map[string]any{"host": "example.com"}, reg.elenco()[0].Config)
	assert.Equal(t, EsitoRifiutato, passi[1].Status)
	assert.Contains(t, passi[1].Error, `"HOST" è un altro modo di scrivere "host"`)
	assert.Equal(t, EsitoRifiutato, passi[2].Status)
	assert.Contains(t, passi[2].Error, `"host_path"`)
}
