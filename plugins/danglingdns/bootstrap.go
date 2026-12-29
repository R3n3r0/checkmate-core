package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"go-va-continous-scanner/plugins/netguard"
)

type voceBootstrap struct {
	servizi  map[string][]string
	scadenza time.Time
}

var (
	muBootstrap    sync.Mutex
	cacheBootstrap = map[string]voceBootstrap{}
	adesso         = time.Now
)

// Registrabile riduce un nome al dominio registrato presso il registro: il
// suffisso pubblico ICANN piu' lungo, piu' un'etichetta. I suffissi privati
// della Public Suffix List (github.io...) non contano: per il registro sono
// domini come gli altri.
func Registrabile(nome string) string {
	parti := strings.Split(nome, ".")
	suffisso := 1
	for k := len(parti) - 1; k >= 1; k-- {
		c := strings.Join(parti[len(parti)-k:], ".")
		if ps, icann := publicsuffix.PublicSuffix(c); icann && ps == c {
			suffisso = k
			break
		}
	}
	if suffisso >= len(parti) {
		return nome
	}
	return strings.Join(parti[len(parti)-suffisso-1:], ".")
}

// bootstrap ritorna la tabella TLD -> URL RDAP, in memoria per 24 ore; se
// l'aggiornamento fallisce si usa quella scaduta.
func bootstrap(ctx context.Context, client *http.Client) (map[string][]string, error) {
	sorgente := urlBootstrap
	if v := strings.TrimSpace(os.Getenv(EnvURLBootstrap)); v != "" {
		sorgente = v
	}
	muBootstrap.Lock()
	voce, ok := cacheBootstrap[sorgente]
	muBootstrap.Unlock()
	if ok && adesso().Before(voce.scadenza) {
		return voce.servizi, nil
	}
	corpo, status, err := leggiRDAP(ctx, client, sorgente, maxBootstrap, "application/json")
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("status %d", status)
	}
	var servizi map[string][]string
	if err == nil {
		var b struct {
			Services [][][]string `json:"services"`
		}
		if json.Unmarshal(corpo, &b) != nil {
			err = errors.New("risposta non valida")
		} else {
			servizi = map[string][]string{}
			for _, s := range b.Services {
				if len(s) < 2 {
					continue
				}
				for _, t := range s[0] {
					servizi[strings.ToLower(strings.TrimSuffix(t, "."))] = s[1]
				}
			}
			if len(servizi) == 0 {
				err = errors.New("tabella vuota")
			}
		}
	}
	if err != nil {
		if ok {
			return voce.servizi, nil
		}
		return nil, fmt.Errorf("bootstrap RDAP da %s: %w", netguard.Oscura(sorgente), err)
	}
	muBootstrap.Lock()
	cacheBootstrap[sorgente] = voceBootstrap{servizi: servizi, scadenza: adesso().Add(durataBootstrap)}
	muBootstrap.Unlock()
	return servizi, nil
}
