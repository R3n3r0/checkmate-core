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
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// URL del bootstrap RDAP di IANA (RFC 9224). EnvURLBootstrap la sostituisce
// ed esiste per i test: non e' nella config del nodo, dove permetterebbe di
// indicare un server RDAP qualunque.
const (
	urlBootstrap    = "https://data.iana.org/rdap/dns.json"
	EnvURLBootstrap = "DANGLING_DNS_RDAP_BOOTSTRAP_URL"

	durataBootstrap = 24 * time.Hour
	maxBootstrap    = 4 << 20
	maxRispostaRDAP = 1 << 20
	maxStatiRDAP    = 30
)

// Stato della registrazione di un dominio.
const (
	regRegistrato    = "registered"
	regNonRegistrato = "unregistered"
	regScaduto       = "expired" // registrato ma scaduto, sospeso o in cancellazione
)

// statiScaduti sono gli stati EPP/RDAP di un dominio che sta per tornare
// libero o non risolve piu' per scadenza (RFC 8056).
var statiScaduti = []string{"redemption period", "pending delete", "client hold", "server hold", "pending restore"}

// errSenzaRDAP: il registro del TLD non offre RDAP.
var errSenzaRDAP = errors.New("il registro non offre RDAP")

// serverRDAP sceglie il server del dominio: la voce con il suffisso piu'
// lungo, preferendo https. errSenzaRDAP se il TLD non e' nel bootstrap.
func serverRDAP(servizi map[string][]string, dominio string) (string, error) {
	parti := strings.Split(dominio, ".")
	for k := len(parti) - 1; k >= 1; k-- {
		urls, ok := servizi[strings.Join(parti[len(parti)-k:], ".")]
		if !ok {
			continue
		}
		var chiaro string
		for _, u := range urls {
			p, err := url.Parse(u)
			if err != nil || p.Host == "" || p.User != nil {
				continue
			}
			if p.Scheme == "https" {
				return u, nil
			}
			if p.Scheme == "http" && chiaro == "" {
				chiaro = u
			}
		}
		if chiaro != "" {
			return chiaro, nil
		}
	}
	return "", errSenzaRDAP
}

// esitoRDAP e' cio' che il registro dice di un dominio.
type esitoRDAP struct {
	Stato    string
	Stati    []string
	Scadenza string
	Server   string
}

// interrogaRDAP chiede il dominio al suo registro.
func interrogaRDAP(ctx context.Context, client *http.Client, dominio string) (esitoRDAP, error) {
	servizi, err := bootstrap(ctx, client)
	if err != nil {
		return esitoRDAP{}, err
	}
	base, err := serverRDAP(servizi, dominio)
	if err != nil {
		return esitoRDAP{}, err
	}
	es := esitoRDAP{Server: netguard.Oscura(base)}
	dest := strings.TrimSuffix(base, "/") + "/domain/" + url.PathEscape(dominio)
	corpo, status, err := leggiRDAP(ctx, client, dest, maxRispostaRDAP, "application/rdap+json, application/json")
	if err != nil {
		return es, fmt.Errorf("RDAP %s: %w", es.Server, err)
	}
	switch {
	case status == http.StatusNotFound:
		es.Stato = regNonRegistrato
		return es, nil
	case status != http.StatusOK:
		return es, fmt.Errorf("RDAP %s: status %d", es.Server, status)
	}
	var d struct {
		ObjectClassName string   `json:"objectClassName"`
		Status          []string `json:"status"`
		Events          []struct {
			Azione string `json:"eventAction"`
			Data   string `json:"eventDate"`
		} `json:"events"`
	}
	if json.Unmarshal(corpo, &d) != nil || (d.ObjectClassName != "" && d.ObjectClassName != "domain") {
		return es, fmt.Errorf("RDAP %s: risposta non valida", es.Server)
	}
	es.Stato = regRegistrato
	for _, s := range d.Status {
		if len(es.Stati) >= maxStatiRDAP {
			break
		}
		s = strings.ToLower(tronca(strings.TrimSpace(s), 60))
		es.Stati = append(es.Stati, s)
		for _, x := range statiScaduti {
			if s == x {
				es.Stato = regScaduto
			}
		}
	}
	for _, e := range d.Events {
		if !strings.EqualFold(e.Azione, "expiration") {
			continue
		}
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(e.Data)); err == nil {
			es.Scadenza = t.UTC().Format(time.RFC3339)
			if t.Before(adesso()) {
				es.Stato = regScaduto
			}
		}
	}
	return es, nil
}

// leggiRDAP fa una GET e legge il corpo, fallendo oltre limite.
func leggiRDAP(ctx context.Context, client *http.Client, dest string, limite int64, accept string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dest, nil)
	if err != nil {
		return nil, 0, errors.New("URL non valida")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New(pulisciHTTP(err))
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, limite+1))
	if err != nil {
		return nil, 0, errors.New(pulisciHTTP(err))
	}
	if int64(len(corpo)) > limite {
		return nil, 0, fmt.Errorf("risposta oltre %d byte", limite)
	}
	return corpo, resp.StatusCode, nil
}

func pulisciHTTP(err error) string {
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
	return tronca(s, 200)
}
