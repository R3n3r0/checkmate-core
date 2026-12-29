package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// Punteggio e' la risposta di FIRST per una CVE.
type Punteggio struct {
	EPSS       float64
	Percentile float64
	Data       string
}

// Interroga chiede i punteggi a blocchi. Un blocco fallito fa fallire tutto:
// un controllo parziale non deve chiudere finding.
func Interroga(ctx context.Context, base string, cves []string) (map[string]Punteggio, int, error) {
	out := map[string]Punteggio{}
	hc := enrich.Client()
	richieste := 0
	for i := 0; i < len(cves); i += blocco {
		parte := cves[i:min(i+blocco, len(cves))]
		if err := limite.Attendi(ctx); err != nil {
			return nil, richieste, err
		}
		richieste++
		q := url.Values{}
		q.Set("cve", strings.Join(parte, ","))
		q.Set("limit", strconv.Itoa(blocco))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return nil, richieste, fmt.Errorf("richiesta non costruibile")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "checkmate-epss-score/0.1")
		corpo, _, err := enrich.Leggi(hc, req, maxRisposta)
		if err != nil {
			if st := enrich.StatusDi(err); st == http.StatusTooManyRequests {
				return nil, richieste, fmt.Errorf("API EPSS: limite di richieste superato (status 429)")
			}
			return nil, richieste, fmt.Errorf("API EPSS non raggiungibile: %v", err)
		}
		var r struct {
			Status string `json:"status"`
			Data   []struct {
				CVE        string `json:"cve"`
				EPSS       any    `json:"epss"`
				Percentile any    `json:"percentile"`
				Date       string `json:"date"`
			} `json:"data"`
		}
		if err := json.Unmarshal(corpo, &r); err != nil {
			return nil, richieste, fmt.Errorf("risposta EPSS non interpretabile")
		}
		if r.Status != "" && !strings.EqualFold(r.Status, "ok") {
			return nil, richieste, fmt.Errorf("API EPSS: status %q", enrich.Tronca(r.Status, 40))
		}
		if len(r.Data) > len(parte) {
			return nil, richieste, errors.New("risposta EPSS con piu' voci delle CVE richieste")
		}
		richiesti := map[string]bool{}
		for _, c := range parte {
			richiesti[c] = true
		}
		for _, d := range r.Data {
			id := strings.ToUpper(strings.TrimSpace(d.CVE))
			if !richiesti[id] {
				continue
			}
			e, ok1 := numero(d.EPSS)
			p, ok2 := numero(d.Percentile)
			if !ok1 || !ok2 {
				return nil, richieste, fmt.Errorf("punteggio EPSS non valido per %s", id)
			}
			out[id] = Punteggio{EPSS: e, Percentile: p, Data: enrich.Tronca(d.Date, 20)}
		}
	}
	return out, richieste, nil
}

// numero accetta il numero come stringa (la forma dell'API) o come numero.
func numero(v any) (float64, bool) {
	var f float64
	switch t := v.(type) {
	case string:
		x, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return 0, false
		}
		f = x
	case float64:
		f = t
	default:
		return 0, false
	}
	if math.IsNaN(f) || f < 0 || f > 1 {
		return 0, false
	}
	return f, true
}
