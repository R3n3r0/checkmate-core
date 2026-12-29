package approvals

import (
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/services/notifier"
)

// notificatoreFinto registra le chiamate; Promemoria risponde come impostato.
type notificatoreFinto struct {
	mu         sync.Mutex
	aperture   []notifier.Snapshot
	promemoria []notifier.Snapshot
	segnale    chan struct{}
	anticipo   time.Duration
	promAttivo bool
}

func nuovoFinto() *notificatoreFinto {
	return &notificatoreFinto{segnale: make(chan struct{}, 16)}
}

func (f *notificatoreFinto) NotificaApertura(s notifier.Snapshot) {
	f.mu.Lock()
	f.aperture = append(f.aperture, s)
	f.mu.Unlock()
	f.segnale <- struct{}{}
}

func (f *notificatoreFinto) NotificaPromemoria(s notifier.Snapshot) {
	f.mu.Lock()
	f.promemoria = append(f.promemoria, s)
	f.mu.Unlock()
	f.segnale <- struct{}{}
}

func (f *notificatoreFinto) Promemoria() (time.Duration, bool) { return f.anticipo, f.promAttivo }

func (f *notificatoreFinto) nAperture() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.aperture)
}

func (f *notificatoreFinto) nPromemoria() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.promemoria)
}

// attendiSegnale aspetta almeno un segnale, entro il timeout.
func (f *notificatoreFinto) attendiSegnale(t *testing.T) {
	t.Helper()
	select {
	case <-f.segnale:
	case <-time.After(2 * time.Second):
		t.Fatal("notifica attesa ma non arrivata")
	}
}

// nessunSegnale verifica che non arrivi altro entro una breve attesa.
func (f *notificatoreFinto) nessunAltroSegnale(t *testing.T) {
	t.Helper()
	select {
	case <-f.segnale:
		t.Fatal("notifica inattesa")
	case <-time.After(150 * time.Millisecond):
	}
}
