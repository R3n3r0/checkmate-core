package main

import (
	"context"
	"fmt"
	"net/http"

	"go-va-continous-scanner/plugins/enrich"
)

// errChiave e' una chiave rifiutata: senza, nessuna query si puo' fare e il
// nodo fallisce.
type errChiave struct{ msg string }

func (e *errChiave) Error() string { return e.msg }

func chiedi(ctx context.Context, hc *http.Client, prov string, req *http.Request) ([]byte, error) {
	if err := limiti[prov].Attendi(ctx); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	corpo, st, err := enrich.Leggi(hc, req, maxRisposta)
	nome := map[string]string{provShodan: "Shodan", provCensys: "Censys"}[prov]
	switch {
	case st == http.StatusUnauthorized || st == http.StatusForbidden:
		return nil, &errChiave{fmt.Sprintf("%s ha rifiutato la chiave (status %d): controlla la variabile indicata in api_key_env e il piano, che deve ammettere la ricerca", nome, st)}
	case st == http.StatusPaymentRequired:
		return nil, &errChiave{fmt.Sprintf("%s: crediti esauriti sul piano (status 402)", nome)}
	case st == http.StatusTooManyRequests:
		return nil, fmt.Errorf("%s: limite di richieste superato (status 429)", nome)
	case err != nil:
		return nil, fmt.Errorf("%s: %w", nome, err)
	}
	return corpo, nil
}
