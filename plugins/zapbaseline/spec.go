package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// La specifica OpenAPI non va data a ZAP com'e'. Il job openapi richiede ogni
// operazione della specifica, POST, PUT e DELETE compresi, con valori
// generati: su un'API vera crea, modifica e cancella dati. Il plugin la
// scarica da se' (attraverso netguard), tiene solo le operazioni GET e HEAD,
// toglie i riferimenti esterni che ZAP andrebbe a scaricare, e passa a ZAP un
// file locale.

const (
	maxSpec       = 10 << 20
	attesaSpec    = 30 * time.Second
	maxOperazioni = 5000
)

// metodiSicuri sono le operazioni lasciate nella specifica.
var metodiSicuri = map[string]bool{"get": true, "head": true}

// chiaviPathItem sono le altre chiavi ammesse in un path item, che non sono
// operazioni.
var chiaviPathItem = map[string]bool{"parameters": true, "summary": true, "description": true, "servers": true}

// specRidotta e' la specifica scritta per ZAP.
type specRidotta struct {
	File       string
	Operazioni int
	Scartate   int
}

// urlSpec valida la URL della specifica: http o https, senza credenziali.
func urlSpec(s string) (*url.URL, error) {
	if len(s) > maxLunghezzaURL {
		return nil, fmt.Errorf("spec_url oltre %d caratteri", maxLunghezzaURL)
	}
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("URL della specifica non valida: %s (attesa http:// o https://)", netguard.Oscura(s))
	}
	if u.User != nil {
		return nil, errors.New("URL della specifica con credenziali: non ammessa")
	}
	if !hostValido(strings.ToLower(u.Hostname())) {
		return nil, fmt.Errorf("URL della specifica con host non valido: %s", netguard.Oscura(s))
	}
	return u, nil
}

// clientSpec e' sostituibile nei test.
var clientSpec = func() *http.Client { return netguard.Client(attesaSpec) }

// caricaSpec scarica, riduce e scrive la specifica. Una specifica chiesta e
// non utilizzabile ferma il nodo: una scansione senza gli endpoint della
// specifica non vede cio' che l'operatore ha chiesto di vedere, e i finding di
// quegli endpoint risulterebbero risolti.
func caricaSpec(ctx context.Context, grezza, dest string) (*specRidotta, error) {
	u, err := urlSpec(grezza)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, attesaSpec)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("richiesta della specifica non costruibile")
	}
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, */*;q=0.1")
	req.Header.Set("User-Agent", "checkmate-zap-baseline")
	resp, err := clientSpec().Do(req)
	if err != nil {
		return nil, fmt.Errorf("specifica %s non scaricata: %v", netguard.Oscura(grezza), netguard.SenzaURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("specifica %s: status %d", netguard.Oscura(grezza), resp.StatusCode)
	}
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxSpec+1))
	if err != nil {
		return nil, fmt.Errorf("specifica %s: %v", netguard.Oscura(grezza), netguard.SenzaURL(err))
	}
	if len(corpo) > maxSpec {
		return nil, fmt.Errorf("specifica oltre %d MiB", maxSpec>>20)
	}
	ridotta, op, scartate, err := RiduciSpec(corpo)
	if err != nil {
		return nil, fmt.Errorf("specifica %s: %v", netguard.Oscura(grezza), err)
	}
	if op == 0 {
		return nil, fmt.Errorf("specifica %s senza operazioni GET o HEAD da importare (%d scartate)", netguard.Oscura(grezza), scartate)
	}
	if err := os.WriteFile(dest, ridotta, 0o600); err != nil {
		return nil, fmt.Errorf("specifica: %w", err)
	}
	return &specRidotta{File: dest, Operazioni: op, Scartate: scartate}, nil
}
