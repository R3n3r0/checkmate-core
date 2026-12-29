package httpcore

import (
	"context"
	"sync"
	"time"
)

// HostLimiter spazia le richieste verso uno stesso host di almeno delay, dopo
// un burst iniziale di richieste senza attesa. E' sicuro per l'uso concorrente
// ed e' pensato per essere condiviso fra piu' client di una stessa run.
type HostLimiter struct {
	mu        sync.Mutex
	delay     time.Duration
	burst     int
	ultimo    map[string]time.Time // istante dell'ultima concessione per host.
	conteggio map[string]int       // richieste gia' concesse per host (per il burst).
}

// NewHostLimiter crea un limiter con la pausa minima fra richieste allo stesso
// host e la dimensione del burst iniziale (burst < 1 vale 1).
func NewHostLimiter(delay time.Duration, burst int) *HostLimiter {
	if burst < 1 {
		burst = 1
	}
	return &HostLimiter{
		delay:     delay,
		burst:     burst,
		ultimo:    make(map[string]time.Time),
		conteggio: make(map[string]int),
	}
}

// Wait blocca finche' non e' lecito fare una richiesta verso host, oppure
// finche' il contesto non scade. Un limiter nil o con delay <= 0 non attende.
func (l *HostLimiter) Wait(ctx context.Context, host string) error {
	if l == nil || l.delay <= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	attesa := l.prenota(host)
	if attesa <= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	t := time.NewTimer(attesa)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// prenota calcola, sotto mutex, quanto attendere e sposta in avanti l'istante
// concesso per host, cosi' che richieste concorrenti si accodino senza
// sovrapporsi.
func (l *HostLimiter) prenota(host string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.conteggio[host] < l.burst {
		l.conteggio[host]++
		l.ultimo[host] = now
		return 0
	}
	prossimo := l.ultimo[host].Add(l.delay)
	if !prossimo.After(now) {
		l.ultimo[host] = now
		return 0
	}
	l.ultimo[host] = prossimo
	return prossimo.Sub(now)
}
