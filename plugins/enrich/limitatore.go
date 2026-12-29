package enrich

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Limitatore

// ErrTempo: il prossimo slot libero cade oltre la scadenza.
var ErrTempo = errors.New("tempo esaurito prima della prossima richiesta consentita")

// Limitatore ammette al massimo Max richieste in una finestra scorrevole. Va
// tenuto globale al processo: il plugin subprocess vive a lungo, e le
// esecuzioni successive condividono il limite verso la fonte.
type Limitatore struct {
	Max      int
	Finestra time.Duration

	mu     sync.Mutex
	storia []time.Time
}

// Attendi blocca finche' una richiesta e' consentita.
func (l *Limitatore) Attendi(ctx context.Context) error {
	for {
		l.mu.Lock()
		ora := time.Now()
		tenute := l.storia[:0]
		for _, t := range l.storia {
			if ora.Sub(t) < l.Finestra {
				tenute = append(tenute, t)
			}
		}
		l.storia = tenute
		if len(l.storia) < l.Max {
			l.storia = append(l.storia, ora)
			l.mu.Unlock()
			return nil
		}
		attesa := l.Finestra - ora.Sub(l.storia[0])
		l.mu.Unlock()
		if d, ok := ctx.Deadline(); ok && ora.Add(attesa).After(d) {
			return ErrTempo
		}
		t := time.NewTimer(attesa)
		select {
		case <-ctx.Done():
			t.Stop()
			return ErrTempo
		case <-t.C:
		}
	}
}

// Azzera dimentica la storia (per i test).
func (l *Limitatore) Azzera() {
	l.mu.Lock()
	l.storia = nil
	l.mu.Unlock()
}
