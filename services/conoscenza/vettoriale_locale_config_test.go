package conoscenza

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
)

// TestVettorialeSpentoNoOp: a vettoriale spento (Config senza endpoint)
// NuovoIndice torna un no-op — Indicizza e Cerca non fanno nulla e non
// propagano errori (FAIL-OPEN), e non scrivono righe.
func TestVettorialeSpentoNoOp(t *testing.T) {
	db := nuovoDB(t)
	ctx := context.Background()

	idx, err := NuovoIndice("", Config{} /* Endpoint vuoto = OFF */, db)
	require.NoError(t, err)
	require.False(t, idx.Attivo())

	require.NoError(t, idx.Indicizza(ctx, Documento{ID: "x", Testo: "qualcosa", Team: "rossi", IngaggioID: 1}))
	res, err := idx.Cerca(ctx, "qualcosa", Filtri{Team: "rossi", IngaggioID: 1}, 10)
	require.NoError(t, err)
	require.Nil(t, res)

	var n int64
	require.NoError(t, db.Model(&model.VettoreDoc{}).Count(&n).Error)
	require.Equal(t, int64(0), n, "a vettoriale spento non si scrive nulla")
}

// TestNuovoIndiceAdapterSconosciuto: un adapter non registrato è un errore di
// configurazione (non un fallimento di disponibilità).
func TestNuovoIndiceAdapterSconosciuto(t *testing.T) {
	_, err := NuovoIndice("inesistente", Config{Endpoint: "https://e.interno/v1", Modello: "m"}, nuovoDB(t))
	require.Error(t, err)
	require.Contains(t, err.Error(), "adapter vettoriale sconosciuto")
}
