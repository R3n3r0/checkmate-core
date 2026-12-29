package consegna

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// erroreOscurato e' un errore di trasporto riscritto senza URL ne' segreti,
// che conserva pero' la sentinella per errors.Is.
type erroreOscurato struct {
	msg   string
	causa error
}

func (e *erroreOscurato) Error() string { return e.msg }
func (e *erroreOscurato) Unwrap() error { return e.causa }

// errorePerIs conserva le sentinelle utili a errors.Is (netguard.ErrBloccato,
// context.DeadlineExceeded) senza riportare il testo originale con la URL.
func errorePerIs(err error) error {
	for _, s := range []error{netguard.ErrBloccato, context.DeadlineExceeded, context.Canceled} {
		if errors.Is(err, s) {
			return s
		}
	}
	return nil
}

func daRitentare(status int, idempotente bool) bool {
	switch {
	case status == http.StatusTooManyRequests, status == http.StatusServiceUnavailable:
		return true
	case status >= 500:
		return idempotente
	}
	return false
}

// erroreDiConnessione dice se err e' avvenuto prima che la richiesta
// partisse (dial rifiutato, DNS): ritentare non crea doppioni.
func erroreDiConnessione(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var dns *net.DNSError
	return errors.As(err, &dns)
}

// Attesa e' il ritardo prima del tentativo i (da 1): backoff esponenziale
// con un po' di casualita', oppure il Retry-After del server se c'e' (in
// secondi), entrambi limitati.
func Attesa(i int, h http.Header) time.Duration {
	if h != nil {
		if s := strings.TrimSpace(h.Get("Retry-After")); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n >= 0 {
				d := time.Duration(n) * time.Second
				if d > RetryAfterMassimo {
					d = RetryAfterMassimo
				}
				return d
			}
		}
	}
	d := AttesaBase << (i - 1)
	if d > AttesaMassima || d <= 0 {
		d = AttesaMassima
	}
	if AttesaBase > 0 {
		d += time.Duration(rand.Int64N(int64(AttesaBase)))
	}
	return d
}

// aspetta dorme d, a meno che il contesto scada prima o la sua scadenza
// cada prima della fine dell'attesa: in quel caso rinuncia subito.
func aspetta(ctx context.Context, d time.Duration) bool {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
