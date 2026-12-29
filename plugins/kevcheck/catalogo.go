package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// voceKEV e' una vulnerabilita' del catalogo.
type voceKEV struct {
	CVE             string   `json:"cveID"`
	Vendor          string   `json:"vendorProject"`
	Prodotto        string   `json:"product"`
	Nome            string   `json:"vulnerabilityName"`
	DataAggiunta    string   `json:"dateAdded"`
	Descrizione     string   `json:"shortDescription"`
	AzioneRichiesta string   `json:"requiredAction"`
	Scadenza        string   `json:"dueDate"`
	Ransomware      string   `json:"knownRansomwareCampaignUse"`
	Note            string   `json:"notes"`
	CWE             []string `json:"cwes"`
}

type catalogo struct {
	Versione string
	Data     string
	Voci     map[string]voceKEV
	Letto    time.Time
}

var (
	muCache sync.Mutex
	cache   = map[string]*catalogo{} // URL -> catalogo
	adesso  = time.Now
)

// Catalogo ritorna il catalogo in cache se e' piu' giovane di ttl, altrimenti
// lo scarica. Se il download fallisce usa la copia in cache fino a
// vecchiaMax, con un avviso.
func Catalogo(ctx context.Context, ttl time.Duration) (*catalogo, string, error) {
	sorgente, err := enrich.BaseURL(EnvURLKEV, urlKEV)
	if err != nil {
		return nil, "", err
	}
	muCache.Lock()
	c := cache[sorgente]
	muCache.Unlock()
	if c != nil && adesso().Sub(c.Letto) < ttl {
		return c, "", nil
	}
	nuovo, err := scarica(ctx, sorgente)
	if err != nil {
		if c != nil && adesso().Sub(c.Letto) < vecchiaMax {
			return c, fmt.Sprintf("catalogo non aggiornato (%v): uso la copia del %s", err, c.Letto.UTC().Format(time.RFC3339)), nil
		}
		return nil, "", err
	}
	muCache.Lock()
	cache[sorgente] = nuovo
	muCache.Unlock()
	return nuovo, "", nil
}

func scarica(ctx context.Context, sorgente string) (*catalogo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sorgente, nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-kev-check/0.1")
	corpo, _, err := enrich.Leggi(enrich.Client(), req, maxCatalogo)
	if err != nil {
		return nil, fmt.Errorf("download del catalogo KEV fallito: %v", err)
	}
	var grezzo struct {
		Versione string            `json:"catalogVersion"`
		Data     string            `json:"dateReleased"`
		Voci     []json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(corpo, &grezzo); err != nil {
		return nil, fmt.Errorf("catalogo KEV non interpretabile")
	}
	if len(grezzo.Voci) == 0 {
		return nil, fmt.Errorf("catalogo KEV vuoto o senza vulnerabilities")
	}
	if len(grezzo.Voci) > maxVoci {
		return nil, fmt.Errorf("catalogo KEV con %d voci, oltre il massimo di %d", len(grezzo.Voci), maxVoci)
	}
	c := &catalogo{Versione: enrich.Tronca(grezzo.Versione, 40), Data: enrich.Tronca(grezzo.Data, 40), Voci: make(map[string]voceKEV, len(grezzo.Voci)), Letto: adesso()}
	for _, raw := range grezzo.Voci {
		var v voceKEV
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		v.CVE = strings.ToUpper(strings.TrimSpace(v.CVE))
		if !enrich.RegexCVE.MatchString(v.CVE) {
			continue
		}
		c.Voci[v.CVE] = v
	}
	if len(c.Voci) == 0 {
		return nil, fmt.Errorf("catalogo KEV senza CVE valide")
	}
	return c, nil
}
