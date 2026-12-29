package agent

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Una chiamata per cui la policy chiede un'approvazione non parte e non si
// sospende: è rifiutata come una negata, con il motivo che rimanda a un
// workflow, e la traccia registra la decisione con l'esito approvazione.
func TestChiamataConApprovazioneNegata(t *testing.T) {
	reg := &registroFinto{}
	c := &copione{passi: []passoCopione{
		chiamaTool([2]string{toolTLS, `{"host":"example.com"}`}),
		risposta("Non ho potuto verificare example.com."),
	}}
	e := nuovoAgente(t, reg, c)
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:4", Nome: "dall-agente", Team: "*", Origine: policy.OrigineDB,
			Origini: []string{policy.OrigineAgente}, Effetti: []string{"net:public"}, Esito: policy.EsitoApprovazione})
	}

	out, err := e.Execute(contestoDelRun("rosso"), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.NoError(t, err)
	assert.Empty(t, reg.elenco(), "la chiamata da approvare non parte")

	tr := traccia(t, out)
	require.Len(t, tr.Steps, 1)
	p := tr.Steps[0]
	assert.Equal(t, EsitoRifiutato, p.Status)
	assert.Contains(t, p.Error, "rifiutata dalla policy (regola db:4)")
	assert.Contains(t, p.Error, "richiede un'approvazione")
	require.NotNil(t, p.Policy)
	assert.Equal(t, "approvazione", p.Policy.Esito)
	assert.Equal(t, "db:4", p.Policy.Regola)
	assert.Contains(t, p.Policy.Motivo, `la regola "dall-agente" chiede un'approvazione per l'effetto net:public`)
	assert.Equal(t, 1, tr.Rejected)

	visto := ultimoMessaggioTool(c.visti[1])
	assert.Contains(t, visto, "chiamata rifiutata dalla policy")
	assert.Contains(t, visto, "lancia il plugin in un workflow")
}

// Una chiamata negata dalla policy non arriva al registry: il modello legge
// il rifiuto con il motivo, delimitato, e il passo è rifiutato con la
// decisione. Una regola fatta apposta (policy.Nuovo, attraverso il campo non
// esportato Executor.regole) nega lo strumento ai workflow del team: è il
// percorso intero, che con PLUGIN_SECRET_TEAMS non si può percorrere perché
// il modello non può indicare segreti.
func TestChiamataNegataDallaPolicy(t *testing.T) {
	reg := &registroFinto{}
	c := &copione{passi: []passoCopione{
		chiamaTool([2]string{toolTLS, `{"host":"example.com"}`}),
		risposta("Non ho potuto verificare example.com."),
	}}
	e := nuovoAgente(t, reg, c)
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "test:rosso", Team: "rosso", Esito: policy.EsitoNega})
	}

	out, err := e.Execute(contestoDelRun("rosso"), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.NoError(t, err)
	assert.Empty(t, reg.elenco(), "la chiamata negata non parte")

	tr := traccia(t, out)
	require.Len(t, tr.Steps, 1)
	p := tr.Steps[0]
	assert.Equal(t, EsitoRifiutato, p.Status)
	assert.Contains(t, p.Error, "rifiutata dalla policy (regola test:rosso)")
	require.NotNil(t, p.Policy)
	assert.Equal(t, "nega", p.Policy.Esito)
	assert.Equal(t, "test:rosso", p.Policy.Regola)
	assert.Contains(t, p.Policy.Motivo, `team "rosso"`)
	assert.Equal(t, []string{"example.com"}, p.Targets)
	assert.Equal(t, 1, tr.Rejected)
	assert.False(t, tr.Coverage.Complete)

	require.GreaterOrEqual(t, len(c.visti), 2)
	visto := ultimoMessaggioTool(c.visti[1])
	assert.Contains(t, visto, "chiamata rifiutata dalla policy")
	assert.Contains(t, visto, "<dati_non_fidati")
	assert.Contains(t, visto, "test:rosso")
}

// Una chiamata consentita porta nella traccia la decisione di
// compatibilità; una rifiutata prima della policy (un *_env negli
// argomenti) non ne ha. Le regole sono quelle dell'ambiente.
func TestChiamataConsentitaDallaPolicy(t *testing.T) {
	t.Setenv(policy.EnvSegretiTeam, "CHIAVE@blu")
	reg := &registroFinto{}
	c := &copione{passi: []passoCopione{
		chiamaTool([2]string{toolTLS, `{"host":"example.com","key_env":"CHIAVE"}`}),
		chiamaTool([2]string{toolTLS, `{"host":"example.com"}`}),
		risposta("ok"),
	}}
	e := nuovoAgente(t, reg, c)

	out, err := e.Execute(contestoDelRun("rosso"), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
	require.NoError(t, err)
	assert.Len(t, reg.elenco(), 1)

	tr := traccia(t, out)
	require.Len(t, tr.Steps, 2)
	assert.Equal(t, EsitoRifiutato, tr.Steps[0].Status)
	assert.Nil(t, tr.Steps[0].Policy, "rifiutata da verificaArgomenti, prima della policy")
	assert.Equal(t, EsitoOK, tr.Steps[1].Status)
	require.NotNil(t, tr.Steps[1].Policy)
	assert.Equal(t, "consenti", tr.Steps[1].Policy.Esito)
	assert.Equal(t, policy.RegolaCompatibilita, tr.Steps[1].Policy.Regola)
}
