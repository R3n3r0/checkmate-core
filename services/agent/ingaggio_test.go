package agent

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// ammette è l'esito del perimetro per una destinazione host scritta come testo.
func ammette(t *testing.T, p *Perimetro, host string) bool {
	t.Helper()
	d, err := estraiDestinazione(host, policy.TipoHost)
	require.NoError(t, err)
	_, ok := p.Ammette(d)
	return ok
}

// Con un run legato a un ingaggio il perimetro dell'agente è l'intersezione fra
// la config e il tetto dell'ingaggio (§1.7): un target che sta nella config ma
// non nel tetto viene rifiutato.
func TestPerimetroLimitatoAlTettoIngaggio(t *testing.T) {
	per, err := ParsePerimetro([]string{"a.example.com", "b.example.com", "evil.com", "198.51.100.0/24", "203.0.113.5"})
	require.NoError(t, err)
	cv := &configValida{perimetro: per}

	// Tetto dell'ingaggio: i sottodomini di example.com e una rete.
	scope := &plugincontract.NetScope{Mode: "applica", Targets: []string{"*.example.com", "198.51.100.0/24"}}
	ctx := runctx.ConRun(context.Background(), runctx.Run{ID: 7, IngaggioID: 42})

	e := &Executor{}
	require.NoError(t, e.limitaPerimetroAllIngaggio(ctx, cv, scope))

	// a/b.example.com coperti da *.example.com, la rete uguale alla rete del
	// tetto; evil.com e 203.0.113.5 fuori dal tetto e scartati.
	assert.Equal(t, []string{"a.example.com", "b.example.com", "198.51.100.0/24"}, cv.perimetro.Voci())

	assert.True(t, ammette(t, cv.perimetro, "a.example.com"))
	assert.True(t, ammette(t, cv.perimetro, "b.example.com"))
	assert.False(t, ammette(t, cv.perimetro, "evil.com"))
	assert.False(t, ammette(t, cv.perimetro, "203.0.113.5"))
}

// FAIL-CLOSED: un run legato a un ingaggio il cui tetto non arriva, o nel quale
// nessun target della config rientra, ferma l'agente.
func TestPerimetroIngaggioFailClosed(t *testing.T) {
	per, err := ParsePerimetro([]string{"evil.com"})
	require.NoError(t, err)
	ctx := runctx.ConRun(context.Background(), runctx.Run{ID: 1, IngaggioID: 9})
	e := &Executor{}

	// NetScope assente: il perimetro dell'ingaggio non è disponibile.
	cv := &configValida{perimetro: per}
	assert.Error(t, e.limitaPerimetroAllIngaggio(ctx, cv, nil))

	// Tetto presente ma nessun target della config vi rientra.
	cv2 := &configValida{perimetro: per}
	err = e.limitaPerimetroAllIngaggio(ctx, cv2, &plugincontract.NetScope{Targets: []string{"example.com"}})
	assert.ErrorContains(t, err, "ingaggio 9")
}

// Senza run, o con un run non legato a un ingaggio (IngaggioID 0), il perimetro
// resta quello della config: comportamento storico, identico a prima.
func TestPerimetroSenzaIngaggioInvariato(t *testing.T) {
	voci := []string{"evil.com", "example.com"}
	e := &Executor{}
	scope := &plugincontract.NetScope{Targets: []string{"example.com"}}

	// Nessun run.
	per, err := ParsePerimetro(voci)
	require.NoError(t, err)
	cv := &configValida{perimetro: per}
	require.NoError(t, e.limitaPerimetroAllIngaggio(context.Background(), cv, scope))
	assert.Equal(t, voci, cv.perimetro.Voci())

	// Run senza ingaggio.
	per2, err := ParsePerimetro(voci)
	require.NoError(t, err)
	cv2 := &configValida{perimetro: per2}
	ctx := runctx.ConRun(context.Background(), runctx.Run{ID: 2})
	require.NoError(t, e.limitaPerimetroAllIngaggio(ctx, cv2, scope))
	assert.Equal(t, voci, cv2.perimetro.Voci())
}

// contenutoNel copre le forme del perimetro: un *.dominio è coperto solo da un
// *.dominio del tetto uguale o più ampio, non da un host o un indirizzo esatto;
// un indirizzo da una rete che lo contiene; una rete solo da una rete che la
// contiene tutta.
func TestContenutoNelTetto(t *testing.T) {
	modello := func(v string) policy.Modello {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		require.NoError(t, err)
		return m
	}
	tetto := []policy.Modello{
		modello("*.example.com"),
		modello("203.0.113.0/24"),
	}

	// Sottodomini: *.a.example.com è dentro *.example.com, *.other.com no.
	assert.True(t, contenutoNel(modello("*.a.example.com"), tetto))
	assert.True(t, contenutoNel(modello("*.example.com"), tetto))
	assert.False(t, contenutoNel(modello("*.other.com"), tetto))
	// example.com esatto NON è coperto da *.example.com (il wildcard non copre
	// l'apice).
	assert.False(t, contenutoNel(modello("example.com"), tetto))
	// Nome dentro i sottodomini del tetto.
	assert.True(t, contenutoNel(modello("www.example.com"), tetto))

	// Indirizzo dentro/fuori la rete del tetto.
	assert.True(t, contenutoNel(modello("203.0.113.9"), tetto))
	assert.False(t, contenutoNel(modello("198.51.100.9"), tetto))

	// Rete contenuta nella rete del tetto; una più ampia no.
	assert.True(t, contenutoNel(modello("203.0.113.0/25"), []policy.Modello{modello("203.0.113.0/24")}))
	assert.False(t, contenutoNel(modello("203.0.0.0/16"), []policy.Modello{modello("203.0.113.0/24")}))
	// Un nome non copre un *.dominio e viceversa.
	assert.False(t, contenutoNel(modello("*.example.com"), []policy.Modello{modello("example.com")}))
}
