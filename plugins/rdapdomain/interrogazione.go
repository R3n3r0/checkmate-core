package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

var errNonTrovato = errors.New("dominio non trovato")

// Interroga trova il server e chiede il dominio. Ritorna errNonTrovato se il
// registro risponde 404.
func Interroga(ctx context.Context, client *http.Client, dominio string) (*Dominio, string, error) {
	servizi, err := Bootstrap(ctx, client)
	if err != nil {
		return nil, "", err
	}
	base, err := ServerPer(servizi, dominio)
	if err != nil {
		return nil, "", err
	}
	server := netguard.Oscura(base)
	dest := strings.TrimSuffix(base, "/") + "/domain/" + url.PathEscape(dominio)
	corpo, status, err := leggi(ctx, client, dest, maxRisposta, "application/rdap+json, application/json")
	if err != nil {
		return nil, server, fmt.Errorf("richiesta RDAP a %s: %w", server, err)
	}
	switch {
	case status == http.StatusNotFound:
		return nil, server, errNonTrovato
	case status != http.StatusOK:
		return nil, server, fmt.Errorf("richiesta RDAP a %s: status %d", server, status)
	}
	var d Dominio
	if err := json.Unmarshal(corpo, &d); err != nil {
		return nil, server, fmt.Errorf("risposta RDAP di %s non valida", server)
	}
	if d.ObjectClassName != "" && d.ObjectClassName != "domain" {
		return nil, server, fmt.Errorf("risposta RDAP di %s: oggetto %q invece di domain", server, tronca(d.ObjectClassName, 40))
	}
	return &d, server, nil
}

// leggi fa una GET e legge il corpo, fallendo oltre limite.
func leggi(ctx context.Context, client *http.Client, dest string, limite int64, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dest, nil)
	if err != nil {
		return nil, 0, errors.New("URL non valida")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "checkmate-rdap-domain/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New(pulisci(err))
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, limite+1))
	if err != nil {
		return nil, 0, errors.New(pulisci(err))
	}
	if int64(len(corpo)) > limite {
		return nil, 0, fmt.Errorf("risposta oltre %d byte", limite)
	}
	return corpo, resp.StatusCode, nil
}

func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}
