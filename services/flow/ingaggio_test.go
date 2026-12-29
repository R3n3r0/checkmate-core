package flow

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
	"gorm.io/gorm"
)

// TestLancioRetrocompatibile: un lancio salvato prima del campo ingaggio (JSON
// senza "ingaggio_id") si legge con IngaggioID 0 (comportamento storico), e un
// lancio con ingaggio fa un giro codifica→lettura senza perdere il legame.
func TestLancioRetrocompatibile(t *testing.T) {
	// Lancio storico, senza i campi dell'ingaggio.
	l, ok := leggiLancio(`{"tipo":"persona","nome":"mario","origine":"manuale"}`)
	require.True(t, ok)
	require.Equal(t, uint(0), l.IngaggioID)
	require.Equal(t, uint(0), l.IngaggioVersione)
	require.Equal(t, "mario", l.Soggetto.Nome)

	// Lancio vuoto "{}" (prosecuzione): si legge, senza ingaggio.
	l, ok = leggiLancio(`{}`)
	require.True(t, ok)
	require.Equal(t, uint(0), l.IngaggioID)

	// Un lancio con ingaggio fa un giro completo senza perdere il legame.
	orig := runctx.Lancio{
		Soggetto:         policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "lucia"},
		Origine:          policy.OrigineManuale,
		IngaggioID:       42,
		IngaggioVersione: 3,
	}
	ricaricato, ok := leggiLancio(codificaLancio(orig))
	require.True(t, ok)
	require.Equal(t, uint(42), ricaricato.IngaggioID)
	require.Equal(t, uint(3), ricaricato.IngaggioVersione)
}

// TestConRipresoEreditaIngaggio: alla ripresa, se chi riprende non indica un
// ingaggio, si eredita quello del run ripreso, così la ripresa resta nel
// perimetro approvato.
func TestConRipresoEreditaIngaggio(t *testing.T) {
	ripreso := codificaLancio(runctx.Lancio{
		Soggetto:         policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "mario"},
		IngaggioID:       7,
		IngaggioVersione: 2,
	})
	// Chi riprende non dice nulla dell'ingaggio.
	l := conRipreso(runctx.Lancio{Soggetto: policy.Soggetto{Tipo: policy.SoggettoAPIKey}}, ripreso)
	require.Equal(t, uint(7), l.IngaggioID)
	require.Equal(t, uint(2), l.IngaggioVersione)

	// Se chi riprende indica un altro ingaggio, vince il suo (non lo si
	// sovrascrive).
	l = conRipreso(runctx.Lancio{IngaggioID: 9, IngaggioVersione: 1}, ripreso)
	require.Equal(t, uint(9), l.IngaggioID)
}

// TestFailClosedTotale: un run legato a un ingaggio che non si legge (store
// muto/ingaggio non attivo) non fa partire NESSUN nodo, nemmeno uno passivo di
// sola lettura. Senza il perimetro confermato non c'è confinamento, e non si
// agisce fuori da un perimetro approvato (§2.5).
func TestFailClosedTotale(t *testing.T) {
	// Policy di base permissiva (nessuna regola => consenti di compatibilità):
	// senza il fail-closed il nodo passivo partirebbe senza perimetro.
	regole := policy.Nuovo()
	// Lo store dell'ingaggio è muto: ogni lettura fallisce.
	ingaggi := func(uint) (*policy.Ingaggio, error) {
		return nil, errors.New("store non disponibile")
	}
	// Nodo PASSIVO: solo net:public, nessun effetto intrusivo.
	man := plugincontract.Manifest{Effects: []plugincontract.Effect{plugincontract.EffectNetPublic}}
	entry := pluginhost.Entry{Manifest: man}
	cfg := json.RawMessage(`{}`)

	run := runctx.Nuovo(7, 1, nil)
	run.Team = "rossi"
	run.IngaggioID = 42 // legato a un ingaggio
	ctx := runctx.ConRun(context.Background(), run)

	d, _, _, _ := decidiNodoConBersagli(ctx, regole, ingaggi, time.Time{}, 7,
		model.Node{Model: gorm.Model{ID: 1}, PluginID: "recon@t"}, entry, cfg, nil, false)
	if d.Esito != policy.EsitoNega {
		t.Fatalf("un nodo passivo legato a un ingaggio illeggibile deve essere negato (fail-closed totale): %+v", d)
	}

	// Controprova: senza ingaggio (IngaggioID 0) lo stesso nodo parte come
	// prima (nessuna regressione per i run non legati a un ingaggio).
	runSenza := runctx.Nuovo(7, 2, nil)
	runSenza.Team = "rossi"
	ctxSenza := runctx.ConRun(context.Background(), runSenza)
	d, _, _, _ = decidiNodoConBersagli(ctxSenza, regole, ingaggi, time.Time{}, 7,
		model.Node{Model: gorm.Model{ID: 1}, PluginID: "recon@t"}, entry, cfg, nil, false)
	if d.Esito == policy.EsitoNega {
		t.Fatalf("un run senza ingaggio non deve essere toccato dal fail-closed: %+v", d)
	}
}

// TestImprontaPolicyIngaggio: l'impronta della policy cambia con l'ingaggio e
// con la sua versione, così un ingaggio modificato/scaduto dopo l'approvazione
// la invalida (§2.4).
func TestImprontaPolicyIngaggio(t *testing.T) {
	n := model.Node{Model: gorm.Model{ID: 3}, PluginID: "scan@t"}
	man := plugincontract.Manifest{Version: "1.0.0", Effects: []plugincontract.Effect{plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}}}`)}
	cfg := json.RawMessage(`{"host":"10.0.0.5"}`)
	rc := nodo.Raccolta{Bersagli: []string{"10.0.0.5"}}

	senza, err := improntaPolicy(1, n, man, pluginhost.Binario{}, "", cfg, rc, nil, false, 0, 0)
	require.NoError(t, err)

	conIngaggio, err := improntaPolicy(1, n, man, pluginhost.Binario{}, "", cfg, rc, nil, false, 5, 1)
	require.NoError(t, err)
	require.NotEqual(t, senza, conIngaggio, "legare un ingaggio cambia l'impronta")

	altraVersione, err := improntaPolicy(1, n, man, pluginhost.Binario{}, "", cfg, rc, nil, false, 5, 2)
	require.NoError(t, err)
	require.NotEqual(t, conIngaggio, altraVersione, "una versione diversa dell'ingaggio cambia l'impronta")

	// Stesso ingaggio e stessa versione: stessa impronta (determinismo).
	uguale, err := improntaPolicy(1, n, man, pluginhost.Binario{}, "", cfg, rc, nil, false, 5, 1)
	require.NoError(t, err)
	require.Equal(t, conIngaggio, uguale)
}
