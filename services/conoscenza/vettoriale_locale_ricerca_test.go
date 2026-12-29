package conoscenza

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRankingDeterministico: Cerca ordina per coseno decrescente e, a parità di
// punteggio, per DocID crescente — stesso risultato a ogni esecuzione.
func TestRankingDeterministico(t *testing.T) {
	db := nuovoDB(t)
	emb := &embedderFinto{versione: "m1", vettori: map[string][]float32{
		"query":   {1, 0, 0},
		"vicino":  {0.9, 0.1, 0},
		"lontano": {0, 1, 0},
		"pari-b":  {0.5, 0.5, 0},
		"pari-a":  {0.5, 0.5, 0}, // stesso vettore di pari-b: pareggio sul coseno
	}}
	idx := NuovoIndiceLocale(db, emb)
	require.True(t, idx.Attivo())

	ctx := context.Background()
	require.NoError(t, idx.Indicizza(ctx,
		Documento{ID: "lontano", Testo: "lontano", Team: "rossi", IngaggioID: 1, Kind: "finding"},
		Documento{ID: "vicino", Testo: "vicino", Team: "rossi", IngaggioID: 1, Kind: "finding"},
		Documento{ID: "pari-b", Testo: "pari-b", Team: "rossi", IngaggioID: 1, Kind: "asset"},
		Documento{ID: "pari-a", Testo: "pari-a", Team: "rossi", IngaggioID: 1, Kind: "asset"},
	))

	res, err := idx.Cerca(ctx, "query", Filtri{Team: "rossi", IngaggioID: 1}, 10)
	require.NoError(t, err)
	ids := func(r []Risultato) []string {
		out := make([]string, len(r))
		for i, x := range r {
			out[i] = x.ID
		}
		return out
	}
	// vicino (più alto), poi i due pari in ordine di DocID, poi lontano.
	require.Equal(t, []string{"vicino", "pari-a", "pari-b", "lontano"}, ids(res))
	require.Greater(t, res[0].Punteggio, res[3].Punteggio)

	// k tronca ai primi.
	res2, err := idx.Cerca(ctx, "query", Filtri{Team: "rossi", IngaggioID: 1}, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"vicino", "pari-a"}, ids(res2))
}

// TestFiltroTeamIngaggio: Cerca filtra SEMPRE per team + ingaggioID. Un
// documento di un altro team o di un altro ingaggio non emerge mai, anche se è
// il più simile. Il filtro Kind, se dato, restringe ancora.
func TestFiltroTeamIngaggio(t *testing.T) {
	db := nuovoDB(t)
	emb := &embedderFinto{versione: "m1", vettori: map[string][]float32{
		"query": {1, 0, 0}, "doc": {1, 0, 0},
	}}
	idx := NuovoIndiceLocale(db, emb)
	ctx := context.Background()

	// Lo stesso testo (stesso vettore, coseno massimo) in partizioni diverse.
	require.NoError(t, idx.Indicizza(ctx,
		Documento{ID: "mio", Testo: "doc", Team: "rossi", IngaggioID: 1, Kind: "finding"},
		Documento{ID: "altro-team", Testo: "doc", Team: "verdi", IngaggioID: 1, Kind: "finding"},
		Documento{ID: "altro-ing", Testo: "doc", Team: "rossi", IngaggioID: 2, Kind: "finding"},
		Documento{ID: "altro-kind", Testo: "doc", Team: "rossi", IngaggioID: 1, Kind: "asset"},
	))

	res, err := idx.Cerca(ctx, "query", Filtri{Team: "rossi", IngaggioID: 1}, 10)
	require.NoError(t, err)
	got := map[string]bool{}
	for _, r := range res {
		got[r.ID] = true
		require.Equal(t, "rossi", r.Team)
		require.Equal(t, uint(1), r.IngaggioID)
	}
	require.True(t, got["mio"])
	require.True(t, got["altro-kind"])
	require.False(t, got["altro-team"], "un doc di un altro team non deve emergere")
	require.False(t, got["altro-ing"], "un doc di un altro ingaggio non deve emergere")

	// Con il filtro Kind resta solo il finding della partizione.
	soloFinding, err := idx.Cerca(ctx, "query", Filtri{Team: "rossi", IngaggioID: 1, Kind: "finding"}, 10)
	require.NoError(t, err)
	require.Len(t, soloFinding, 1)
	require.Equal(t, "mio", soloFinding[0].ID)
}
