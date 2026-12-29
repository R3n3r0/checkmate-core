package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

type voceCache struct {
	servizi  map[string][]string
	scadenza time.Time
}

var (
	muCache sync.Mutex
	cache   = map[string]voceCache{}
)

// Bootstrap ritorna la tabella TLD -> URL RDAP. La tabella resta in memoria
// per durataCache; se l'aggiornamento fallisce si usa quella scaduta.
func Bootstrap(ctx context.Context, client *http.Client) (map[string][]string, error) {
	sorgente := urlBootstrap
	if v := strings.TrimSpace(os.Getenv(EnvURLBootstrap)); v != "" {
		sorgente = v
	}
	muCache.Lock()
	voce, ok := cache[sorgente]
	muCache.Unlock()
	if ok && adesso().Before(voce.scadenza) {
		return voce.servizi, nil
	}
	servizi, err := scaricaBootstrap(ctx, client, sorgente)
	if err != nil {
		if ok {
			return voce.servizi, nil
		}
		return nil, err
	}
	muCache.Lock()
	cache[sorgente] = voceCache{servizi: servizi, scadenza: adesso().Add(durataCache)}
	muCache.Unlock()
	return servizi, nil
}

func scaricaBootstrap(ctx context.Context, client *http.Client, sorgente string) (map[string][]string, error) {
	corpo, status, err := leggi(ctx, client, sorgente, maxBootstrap, "application/json")
	if err != nil {
		return nil, fmt.Errorf("bootstrap RDAP da %s: %w", netguard.Oscura(sorgente), err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("bootstrap RDAP da %s: status %d", netguard.Oscura(sorgente), status)
	}
	var b struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(corpo, &b); err != nil {
		return nil, fmt.Errorf("bootstrap RDAP da %s non valido", netguard.Oscura(sorgente))
	}
	out := map[string][]string{}
	for _, s := range b.Services {
		if len(s) < 2 {
			continue
		}
		for _, t := range s[0] {
			out[strings.ToLower(strings.TrimSuffix(t, "."))] = s[1]
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("bootstrap RDAP da %s vuoto", netguard.Oscura(sorgente))
	}
	return out, nil
}

// ServerPer sceglie il server RDAP del dominio: la voce del bootstrap con il
// suffisso piu' lungo, preferendo https.
func ServerPer(servizi map[string][]string, dominio string) (string, error) {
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
	return "", fmt.Errorf("nessun server RDAP per .%s nel bootstrap di IANA: il registro non offre RDAP", parti[len(parti)-1])
}
