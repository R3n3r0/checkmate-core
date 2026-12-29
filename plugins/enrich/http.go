package enrich

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/netguard"
	"io"
	"net/http"
)

// HTTP

// Client ritorna un client netguard che rifiuta i redirect verso un altro
// host: le chiavi viaggiano in header (o in query) che net/http non toglie
// sui redirect.
func Client() *http.Client {
	hc := netguard.Client(0)
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("redirect verso un altro host rifiutato")
		}
		return netguard.LimitaRedirect(req, via)
	}
	return hc
}

// ErrStatus e' l'errore di una risposta con status inatteso.
type ErrStatus struct{ Status int }

func (e *ErrStatus) Error() string { return fmt.Sprintf("status %d", e.Status) }

// StatusDi ritorna lo status di un ErrStatus, 0 altrimenti.
func StatusDi(err error) int {
	var es *ErrStatus
	if errors.As(err, &es) {
		return es.Status
	}
	return 0
}

// Leggi esegue la richiesta e legge al massimo max byte del corpo, fallendo
// oltre. Ritorna il corpo anche per gli status >= 400 (con ErrStatus), cosi'
// chi chiama puo' distinguere un 404 "nessun dato". Gli errori non
// contengono la URL (che puo' portare una chiave in query).
func Leggi(hc *http.Client, req *http.Request, max int64) ([]byte, int, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, resp.StatusCode, netguard.SenzaURL(err)
	}
	if int64(len(corpo)) > max {
		return nil, resp.StatusCode, fmt.Errorf("risposta oltre %d KiB", max>>10)
	}
	if resp.StatusCode >= 400 {
		return corpo, resp.StatusCode, &ErrStatus{Status: resp.StatusCode}
	}
	return corpo, resp.StatusCode, nil
}
