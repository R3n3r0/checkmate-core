package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	// I fusi come nel binario del server.
	_ "time/tzdata"

	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// contestoDelRun è il contesto di un nodo agente (ID 12) di un run del
// workflow 3 del team, lanciato da una persona dalla console.
func contestoDelRun(team string) context.Context {
	rc := runctx.Nuovo(7, 3, nil)
	rc.Team = team
	rc.Lancio = runctx.Lancio{
		Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna", Ruolo: "operator", Team: team, PerTeam: true},
		Origine:  policy.OrigineManuale,
	}
	ctx := runctx.ConRun(context.Background(), rc)
	return runctx.ConNodo(ctx, runctx.Nodo{ID: 12})
}

// La richiesta di una chiamata ha il soggetto di chi ha lanciato il run,
// mai uno più ampio, l'origine agente al posto di quella del lancio, il
// nodo dell'agente e gli effetti dello strumento; senza run, soggetto e team
// vuoti come per il flow.
func TestRichiestaChiamata(t *testing.T) {
	sv := strumentoValido{PluginID: idTLS, Manifest: manifestFinti[idTLS]}
	ctx := contestoDelRun("rosso")

	r, fuori, forse := richiestaChiamata(ctx, sv, json.RawMessage(`{"host":"example.com"}`), []string{"https://Example.com:443/x", "example.com"}, false)
	assert.Equal(t, policy.OrigineAgente, r.Origine)
	lancio, _ := runctx.RunDi(ctx)
	assert.Equal(t, lancio.Lancio.Soggetto, r.Soggetto)
	assert.Equal(t, uint(3), r.WorkflowID)
	assert.Equal(t, "rosso", r.WorkflowTeam)
	assert.Equal(t, uint(12), r.NodoID)
	assert.Equal(t, idTLS, r.PluginID)
	assert.Equal(t, []string{"net:public", "net:private", "intrusive"}, r.Effetti, "manifest senza effetti: default prudente")
	assert.Empty(t, r.Segreti)
	assert.Empty(t, r.Bersagli, "nessuna regola guarda i bersagli: non si estraggono")
	assert.False(t, r.Quando.IsZero())
	assert.Zero(t, fuori)
	assert.False(t, forse)

	// Se una regola li guarda, i bersagli sono le destinazioni già lette
	// dagli argomenti, normalizzate.
	r, _, _ = richiestaChiamata(ctx, sv, nil, []string{"https://Example.com:443/x", "example.com"}, true)
	assert.Equal(t, []string{"example.com"}, r.Bersagli)

	// I nomi dei segreti vengono dagli argomenti, mai i valori.
	r, _, _ = richiestaChiamata(ctx, sv, json.RawMessage(`{"cfg":{"key_env":"CHIAVE"}}`), nil, false)
	assert.Equal(t, []string{"CHIAVE"}, r.Segreti)

	// Senza run nel contesto.
	r, _, _ = richiestaChiamata(context.Background(), sv, nil, nil, false)
	assert.Equal(t, policy.Soggetto{}, r.Soggetto)
	assert.Empty(t, r.WorkflowTeam)
	assert.Zero(t, r.WorkflowID)
	assert.Zero(t, r.NodoID)
	assert.Equal(t, policy.OrigineAgente, r.Origine)
}

// Con PLUGIN_SECRET_TEAMS la decisione di una chiamata che usa un segreto
// non concesso al team del run nega, con la regola e il motivo del flow.
// Negli argomenti veri i campi *_env sono bloccati da verificaArgomenti (il
// test dopo), quindi qui si chiama direttamente la decisione.
func TestDecisioneChiamataSegretoNegato(t *testing.T) {
	t.Setenv(policy.EnvSegretiTeam, "CHIAVE@blu")
	e := New(&registroFinto{})
	sv := strumentoValido{PluginID: idKEV, Manifest: manifestFinti[idKEV]}

	dec, _, err := e.decidiChiamata(contestoDelRun("rosso"), sv, json.RawMessage(`{"api_key_env":"CHIAVE"}`), []string{"example.com"})
	require.Error(t, err)
	assert.Equal(t, "nega", dec.Esito)
	assert.Equal(t, "env:PLUGIN_SECRET_TEAMS:CHIAVE", dec.Regola)
	assert.Equal(t, err.Error(), dec.Motivo)
	assert.Contains(t, dec.Motivo, `team "rosso"`)

	// Al team a cui è concesso, e senza run, si consente.
	dec, _, err = e.decidiChiamata(contestoDelRun("blu"), sv, json.RawMessage(`{"api_key_env":"CHIAVE"}`), []string{"example.com"})
	require.NoError(t, err)
	assert.Equal(t, DecisionePolicy{Esito: "consenti", Regola: policy.RegolaCompatibilita, Motivo: dec.Motivo}, dec)
	_, _, err = e.decidiChiamata(context.Background(), sv, json.RawMessage(`{"api_key_env":"CHIAVE"}`), nil)
	require.NoError(t, err)

	// Un'approvazione è una negazione, con il motivo che dice cosa fare;
	// un esito sconosciuto ferma la chiamata.
	err = esitoDellaChiamata(policy.Decisione{Esito: policy.EsitoApprovazione, Regola: "r", Motivo: "m"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "richiede un'approvazione")
	assert.Contains(t, err.Error(), "lancia il plugin in un workflow")
	require.Error(t, esitoDellaChiamata(policy.Decisione{Esito: "forse", Regola: "r"}))
	require.NoError(t, esitoDellaChiamata(policy.Decisione{Esito: policy.EsitoConsenti}))
}

// Le finestre delle regole si valutano all'ora di ogni chiamata
// (Executor.orologio): la stessa chiamata è negata dentro la finestra, con la
// finestra nel motivo, e parte fuori.
func TestDecisioneChiamataConFinestra(t *testing.T) {
	f, err := policy.ParseFinestra("lun-ven 08:00-19:00 Europe/Rome")
	require.NoError(t, err)
	e := New(&registroFinto{})
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:5", Nome: "niente-invasivi-in-orario", Team: "*", Origine: policy.OrigineDB,
			Effetti: []string{"intrusive"}, Finestre: []policy.Finestra{f}, Esito: policy.EsitoNega})
	}
	roma, err := time.LoadLocation("Europe/Rome")
	require.NoError(t, err)
	ora := time.Date(2026, 11, 30, 10, 0, 0, 0, roma)
	e.orologio = func() time.Time { return ora }
	sv := strumentoValido{PluginID: idTLS, Manifest: manifestFinti[idTLS]}

	dec, _, err := e.decidiChiamata(contestoDelRun("rosso"), sv, json.RawMessage(`{"host":"example.com"}`), []string{"example.com"})
	require.Error(t, err)
	assert.Equal(t, "nega", dec.Esito)
	assert.Equal(t, `la regola "niente-invasivi-in-orario" nega l'effetto intrusive (finestra lun-ven 08:00-19:00 Europe/Rome)`, dec.Motivo)

	ora = time.Date(2026, 11, 30, 19, 30, 0, 0, roma)
	dec, _, err = e.decidiChiamata(contestoDelRun("rosso"), sv, json.RawMessage(`{"host":"example.com"}`), []string{"example.com"})
	require.NoError(t, err)
	assert.Equal(t, "consenti", dec.Esito)
}
