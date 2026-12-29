package conoscenza

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
)

// TestReindicizzazioneSostituisce: reindicizzare lo stesso DocID nella stessa
// partizione ne sostituisce la riga (cancella-e-inserisci), non la duplica.
func TestReindicizzazioneSostituisce(t *testing.T) {
	db := nuovoDB(t)
	emb := &embedderFinto{versione: "m1", vettori: map[string][]float32{"a": {1, 0, 0}, "b": {0, 1, 0}}}
	idx := NuovoIndiceLocale(db, emb)
	ctx := context.Background()

	require.NoError(t, idx.Indicizza(ctx, Documento{ID: "x", Testo: "a", Team: "rossi", IngaggioID: 1}))
	require.NoError(t, idx.Indicizza(ctx, Documento{ID: "x", Testo: "b", Team: "rossi", IngaggioID: 1}))

	var n int64
	require.NoError(t, db.Model(&model.VettoreDoc{}).Where("doc_id = ?", "x").Count(&n).Error)
	require.Equal(t, int64(1), n)
	var riga model.VettoreDoc
	require.NoError(t, db.First(&riga, "doc_id = ?", "x").Error)
	require.Equal(t, "b", riga.Testo)
}

// TestIndicizzaDeduplicaLotto: due documenti con la stessa chiave logica
// (team, ingaggioID, ID) nello stesso lotto non lasciano righe doppie dopo il
// delete-poi-insert; vince l'ultimo.
func TestIndicizzaDeduplicaLotto(t *testing.T) {
	db := nuovoDB(t)
	emb := &embedderFinto{versione: "m1", vettori: map[string][]float32{"a": {1, 0, 0}, "b": {0, 1, 0}}}
	idx := NuovoIndiceLocale(db, emb)
	ctx := context.Background()

	require.NoError(t, idx.Indicizza(ctx,
		Documento{ID: "x", Testo: "a", Team: "rossi", IngaggioID: 1},
		Documento{ID: "x", Testo: "b", Team: "rossi", IngaggioID: 1},
	))

	var n int64
	require.NoError(t, db.Model(&model.VettoreDoc{}).Where("doc_id = ?", "x").Count(&n).Error)
	require.Equal(t, int64(1), n, "chiave ripetuta nello stesso lotto non deve lasciare righe doppie")
	var riga model.VettoreDoc
	require.NoError(t, db.First(&riga, "doc_id = ?", "x").Error)
	require.Equal(t, "b", riga.Testo, "deve vincere l'ultimo documento del lotto")
}

// TestVersioneModelloIgnorata: vettori di una versione di modello diversa da
// quella corrente non sono confrontabili e non emergono.
func TestVersioneModelloIgnorata(t *testing.T) {
	db := nuovoDB(t)
	ctx := context.Background()

	// Indicizzati con il modello "vecchio".
	vecchio := &embedderFinto{versione: "vecchio", vettori: map[string][]float32{"doc": {1, 0, 0}}}
	require.NoError(t, NuovoIndiceLocale(db, vecchio).Indicizza(ctx,
		Documento{ID: "d", Testo: "doc", Team: "rossi", IngaggioID: 1}))

	// Ricerca con il modello "nuovo": la riga esiste ma è di un'altra versione.
	nuovo := &embedderFinto{versione: "nuovo", vettori: map[string][]float32{"query": {1, 0, 0}}}
	res, err := NuovoIndiceLocale(db, nuovo).Cerca(ctx, "query", Filtri{Team: "rossi", IngaggioID: 1}, 10)
	require.NoError(t, err)
	require.Empty(t, res)
}
