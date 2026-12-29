package pluginhost

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/plugincontract"
)

// esecFinto è un EsecutoreCompleto il cui Execute segnala di essere partito e
// poi aspetta che il test lo liberi: così si osserva quante esecuzioni il
// semaforo lascia correre insieme.
type esecFinto struct {
	partito   chan struct{}
	libera    chan struct{}
	conteggio int64
}

func (e *esecFinto) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	atomic.AddInt64(&e.conteggio, 1)
	e.partito <- struct{}{}
	<-e.libera
	return plugincontract.Output{}, nil
}

func (e *esecFinto) Get(string) (Entry, bool) { return Entry{}, false }
func (e *esecFinto) List() []Entry            { return nil }
func (e *esecFinto) ManifestOf(string) (plugincontract.Manifest, bool) {
	return plugincontract.Manifest{}, false
}
func (e *esecFinto) ChiamateParallele(string) int               { return 0 }
func (e *esecFinto) ValidaConfig(string, json.RawMessage) error { return nil }

// TestLimiteConcorrenza: con max 2, non più di due esecuzioni corrono insieme;
// la terza parte solo quando una delle due libera il posto.
func TestLimiteConcorrenza(t *testing.T) {
	inner := &esecFinto{partito: make(chan struct{}, 8), libera: make(chan struct{})}
	lim := NuovoLimiteConcorrenza(inner, 2)
	require.NotNil(t, lim)

	for i := 0; i < 3; i++ {
		go func() { _, _ = lim.Execute(context.Background(), "x", plugincontract.Input{}) }()
	}

	// Due partono subito.
	for i := 0; i < 2; i++ {
		select {
		case <-inner.partito:
		case <-time.After(time.Second):
			t.Fatal("le prime due esecuzioni dovevano partire subito")
		}
	}
	// La terza no: il semaforo è pieno.
	select {
	case <-inner.partito:
		t.Fatal("la terza esecuzione non doveva partire con il semaforo pieno")
	case <-time.After(100 * time.Millisecond):
	}

	// Liberando un posto, la terza parte.
	inner.libera <- struct{}{}
	select {
	case <-inner.partito:
	case <-time.After(time.Second):
		t.Fatal("liberato un posto, la terza doveva partire")
	}

	// Sblocca le restanti.
	close(inner.libera)
}

// TestLimiteConcorrenzaContesto: chi aspetta un posto esce se il contesto
// scade, senza eseguire.
func TestLimiteConcorrenzaContesto(t *testing.T) {
	inner := &esecFinto{partito: make(chan struct{}, 8), libera: make(chan struct{})}
	lim := NuovoLimiteConcorrenza(inner, 1)
	require.NotNil(t, lim)

	// Occupa l'unico posto.
	go func() { _, _ = lim.Execute(context.Background(), "x", plugincontract.Input{}) }()
	<-inner.partito

	// Un secondo chiamante con contesto che scade: non parte, torna l'errore
	// del contesto.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := lim.Execute(ctx, "y", plugincontract.Input{})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int64(1), atomic.LoadInt64(&inner.conteggio), "il secondo non ha eseguito")

	close(inner.libera)
}

// TestNuovoLimiteConcorrenzaNil: max <= 0 significa nessun limite (nil), così
// il chiamante usa l'esecutore così com'è.
func TestNuovoLimiteConcorrenzaNil(t *testing.T) {
	inner := &esecFinto{}
	assert.Nil(t, NuovoLimiteConcorrenza(inner, 0))
	assert.Nil(t, NuovoLimiteConcorrenza(inner, -5))
}
