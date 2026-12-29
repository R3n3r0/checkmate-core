package httpcore

import (
	"errors"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// RetryPolicy descrive i ritentativi. Max 0 = nessun ritentativo. Backoff e'
// la pausa base, raddoppiata a ogni tentativo (con un tetto). SoloTransitori
// limita i ritentativi agli errori di rete transitori e al 429/5xx.
type RetryPolicy struct {
	Max            int
	Backoff        time.Duration
	SoloTransitori bool
}

const backoffMassimo = 10 * time.Second

// transitorio dice se vale la pena ritentare. Un blocco di netguard non e' mai
// transitorio. Il 429/503 (Rallenta) e i 5xx lo sono. Con SoloTransitori gli
// errori di rete contano solo se riconoscibili come temporanei.
func transitorio(resp *Response, err error, soloTransitori bool) bool {
	if resp != nil && resp.Rallenta {
		return true
	}
	if errors.Is(err, ErrRallenta) {
		return true
	}
	if err != nil {
		if errors.Is(err, netguard.ErrBloccato) {
			return false
		}
		if !soloTransitori {
			return true
		}
		return erroreTransitorio(err)
	}
	return resp != nil && resp.Status >= 500
}

// erroreTransitorio riconosce, dal testo gia' ripulito, gli errori di rete che
// ha senso ritentare.
func erroreTransitorio(err error) bool {
	s := strings.ToLower(err.Error())
	for _, m := range []string{"tempo scaduto", "reset", "refused", "broken pipe", "eof", "timeout"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// backoff calcola l'attesa prima del tentativo numero tent (0-based).
func backoff(base time.Duration, tent int) time.Duration {
	if base <= 0 {
		base = 200 * time.Millisecond
	}
	d := base << tent
	if d <= 0 || d > backoffMassimo {
		return backoffMassimo
	}
	return d
}
