package conoscenza

import (
	"context"
	"encoding/binary"
	"math"
)

// --- no-op a vettoriale spento ------------------------------------------

// indiceSpento è l'IndiceVettoriale quando il vettoriale è OFF (nessun endpoint
// di embeddings). È un no-op totale: non scrive, non cerca, non propaga errori
// — il comportamento è identico a oggi (FAIL-OPEN sul semantico).
type indiceSpento struct{}

func (indiceSpento) Attivo() bool                                  { return false }
func (indiceSpento) Indicizza(context.Context, ...Documento) error { return nil }
func (indiceSpento) Cerca(context.Context, string, Filtri, int) ([]Risultato, error) {
	return nil, nil
}

// --- coseno e serializzazione -------------------------------------------

// coseno è la similarità coseno fra due vettori: 0 se le lunghezze differiscono
// o una norma è nulla (vettori non confrontabili). In [-1, 1].
func coseno(a, b []float32) float32 {
	if len(a) != len(b) || len(a) == 0 {
		return 0
	}
	var prod, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		prod += x * y
		na += x * x
		nb += y * y
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return float32(prod / (math.Sqrt(na) * math.Sqrt(nb)))
}

// serializzaEmbedding impacchetta un []float32 in little-endian (4 byte per
// componente): un blob portabile fra dialetti, indipendente dall'architettura.
func serializzaEmbedding(v []float32) []byte {
	b := make([]byte, 4*len(v))
	for i, f := range v {
		binary.LittleEndian.PutUint32(b[i*4:], math.Float32bits(f))
	}
	return b
}

// deserializzaEmbedding ricostruisce il []float32 dal blob. Un blob di
// lunghezza non multipla di 4 (corrotto) torna nil.
func deserializzaEmbedding(b []byte) []float32 {
	if len(b) == 0 || len(b)%4 != 0 {
		return nil
	}
	v := make([]float32, len(b)/4)
	for i := range v {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[i*4:]))
	}
	return v
}
