package conoscenza

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCoseno: il coseno è corretto, gestisce i casi limite e sta in [-1,1].
func TestCoseno(t *testing.T) {
	require.InDelta(t, 1.0, coseno([]float32{1, 0}, []float32{2, 0}), 1e-6)   // stessa direzione
	require.InDelta(t, 0.0, coseno([]float32{1, 0}, []float32{0, 1}), 1e-6)   // ortogonali
	require.InDelta(t, -1.0, coseno([]float32{1, 0}, []float32{-1, 0}), 1e-6) // opposti
	require.Equal(t, float32(0), coseno([]float32{1, 0}, []float32{0, 0}))    // norma nulla
	require.Equal(t, float32(0), coseno([]float32{1, 0}, []float32{1, 0, 0})) // dim diversa
}

// TestSerializzazione: serializza/deserializza è identità, e un blob corrotto
// torna nil.
func TestSerializzazione(t *testing.T) {
	v := []float32{0.5, -1.25, 3, float32(math.Pi)}
	require.Equal(t, v, deserializzaEmbedding(serializzaEmbedding(v)))
	require.Nil(t, deserializzaEmbedding([]byte{1, 2, 3})) // non multiplo di 4
	require.Nil(t, deserializzaEmbedding(nil))
}
