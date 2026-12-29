package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Con un team in "registra" e una destinazione fuori dagli ambiti la
// chiamata parte, e la traccia ha la decisione con solo_registra; in
// "applica" la stessa chiamata è rifiutata con la regola bersagli:<team>.
// I bersagli sono le destinazioni normalizzate (la URL diventa l'host).
func TestChiamataBersagliRegistraEApplica(t *testing.T) {
	ambito, err := policy.ParseModello("altro.example", policy.OpzioniPerimetro)
	require.NoError(t, err)
	for _, modo := range []policy.Modalita{policy.ModalitaRegistra, policy.ModalitaApplica} {
		reg := &registroFinto{}
		c := &copione{passi: []passoCopione{
			chiamaTool([2]string{toolTLS, `{"host":"https://Example.com:443/x"}`}),
			risposta("fatto"),
		}}
		e := nuovoAgente(t, reg, c)
		e.regole = func() *policy.Insieme {
			return policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{ambito}}).
				ConModalita(map[string]policy.Modalita{"rosso": modo})
		}
		out, err := e.Execute(contestoDelRun("rosso"), ID, plugincontract.Input{Config: cfgJSON(t, cfgBase(idTLS))})
		require.NoError(t, err, modo)
		p := traccia(t, out).Steps[0]
		require.NotNil(t, p.Policy, modo)
		assert.Equal(t, "bersagli:rosso", p.Policy.Regola, modo)
		assert.Contains(t, p.Policy.Motivo, "il bersaglio example.com non è negli ambiti autorizzati", modo)
		if modo == policy.ModalitaRegistra {
			assert.Equal(t, EsitoOK, p.Status)
			assert.True(t, p.Policy.SoloRegistra)
			assert.Equal(t, "consenti", p.Policy.Esito)
			assert.Len(t, reg.elenco(), 1)
			b, _ := json.Marshal(p.Policy)
			assert.Contains(t, string(b), `"solo_registra":true`)
		} else {
			assert.Equal(t, EsitoRifiutato, p.Status)
			assert.False(t, p.Policy.SoloRegistra)
			assert.Equal(t, "nega", p.Policy.Esito)
			assert.Empty(t, reg.elenco())
		}
	}
}

// Oltre il tetto le destinazioni sono incomplete: in applica si nega anche
// se le prime stanno tutte negli ambiti.
func TestChiamataBersagliIncompleti(t *testing.T) {
	sv := strumentoValido{PluginID: idTLS, Manifest: manifestFinti[idTLS]}
	tante := make([]string, 0, policy.MaxBersagli+1)
	for i := range policy.MaxBersagli + 1 {
		tante = append(tante, fmt.Sprintf("h%d.lab.example", i))
	}
	r, fuori, forse := richiestaChiamata(contestoDelRun("rosso"), sv, nil, tante, true)
	assert.True(t, r.BersagliIncompleti)
	assert.Equal(t, 1, fuori)
	assert.False(t, forse)
	r, _, _ = richiestaChiamata(contestoDelRun("rosso"), sv, nil, tante[:10], true)
	assert.False(t, r.BersagliIncompleti)

	ambito, err := policy.ParseModello("*.lab.example", policy.OpzioniPerimetro)
	require.NoError(t, err)
	e := New(&registroFinto{})
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{ambito}}).
			ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaApplica})
	}
	dec, _, err := e.decidiChiamata(contestoDelRun("rosso"), sv, nil, tante)
	require.Error(t, err)
	assert.Equal(t, "bersagli:rosso", dec.Regola)
	assert.Contains(t, dec.Motivo, "troppi bersagli")
	dec, _, err = e.decidiChiamata(contestoDelRun("rosso"), sv, nil, tante[:3])
	require.NoError(t, err)
	assert.Equal(t, "3 bersagli negli ambiti autorizzati", dec.Motivo)
}

// Caso 6 della review nell'agente: una chiamata in un workflow comune
// lanciato da chi lavora per team si controlla con gli ambiti dei suoi team.
func TestChiamataInUnComune(t *testing.T) {
	ambito, err := policy.ParseModello("ok.example.com", policy.OpzioniPerimetro)
	require.NoError(t, err)
	e := New(&registroFinto{})
	e.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:1", Team: "rosso", Esito: policy.EsitoConsenti, Bersagli: []policy.Modello{ambito}}).
			ConModalita(map[string]policy.Modalita{"rosso": policy.ModalitaApplica})
	}
	rc := runctx.Nuovo(7, 3, nil)
	rc.Lancio = runctx.Lancio{Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna", Team: "rosso", PerTeam: true}, Origine: policy.OrigineManuale}
	ctx := runctx.ConRun(context.Background(), rc)
	sv := strumentoValido{PluginID: idTLS, Manifest: manifestFinti[idTLS]}
	dec, _, err := e.decidiChiamata(ctx, sv, nil, []string{"evil.com"})
	require.Error(t, err)
	assert.Equal(t, "bersagli:lancio:rosso", dec.Regola)
	dec, scope, err := e.decidiChiamata(ctx, sv, nil, []string{"ok.example.com"})
	require.NoError(t, err)
	assert.Equal(t, "bersagli:lancio:rosso", dec.Regola)
	// Gli ambiti dei team di chi lancia vanno allo strumento (netguard).
	require.NotNil(t, scope)
	assert.Equal(t, plugincontract.NetScope{Mode: "applica", Targets: []string{"ok.example.com"}}, *scope)
	assert.Equal(t, "applica", dec.Netguard)
}
