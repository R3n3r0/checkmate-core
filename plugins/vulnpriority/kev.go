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

// --- catalogo KEV (CISA e VulnCheck) ---------------------------------------

// voceKEV e' cio' che serve di una CVE in un catalogo KEV.
type voceKEV struct {
	Ransomware   bool   `json:"ransomware"`
	DataAggiunta string `json:"date_added,omitempty"`
}

// catalogoKEV e' un catalogo in memoria.
type catalogoKEV struct {
	Versione string
	Voci     map[string]voceKEV
	Letto    time.Time
}

var (
	muCataloghi sync.Mutex
	cataloghi   = map[string]*catalogoKEV{} // fonte+URL -> catalogo
)

// conCache ritorna il catalogo in cache se e' piu' giovane di ttl,
// altrimenti lo ricarica con carica. Se il caricamento fallisce usa la copia
// in cache fino a vecchiaMax, con un avviso.
func conCache(chiave string, ttl time.Duration, carica func() (*catalogoKEV, error)) (*catalogoKEV, string, error) {
	muCataloghi.Lock()
	c := cataloghi[chiave]
	muCataloghi.Unlock()
	if c != nil && adesso().Sub(c.Letto) < ttl {
		return c, "", nil
	}
	nuovo, err := carica()
	if err != nil {
		if c != nil && adesso().Sub(c.Letto) < vecchiaMax {
			return c, fmt.Sprintf("%v: uso la copia del %s", err, c.Letto.UTC().Format(time.RFC3339)), nil
		}
		return nil, "", err
	}
	muCataloghi.Lock()
	cataloghi[chiave] = nuovo
	muCataloghi.Unlock()
	return nuovo, "", nil
}

// CatalogoCISA scarica (o prende dalla cache) il catalogo KEV della CISA.
func CatalogoCISA(ctx context.Context, ttl time.Duration) (*catalogoKEV, string, error) {
	sorgente, err := enrich.BaseURL(EnvURLKEV, urlKEV)
	if err != nil {
		return nil, "", err
	}
	return conCache("cisa\x00"+sorgente, ttl, func() (*catalogoKEV, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, sorgente, nil)
		if err != nil {
			return nil, fmt.Errorf("richiesta non costruibile")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "checkmate-vuln-priority-intel/"+versione)
		corpo, _, err := enrich.Leggi(enrich.Client(), req, maxCatalogoKEV)
		if err != nil {
			return nil, fmt.Errorf("download del catalogo CISA KEV fallito: %v", err)
		}
		var grezzo struct {
			Versione string `json:"catalogVersion"`
			Voci     []struct {
				CVE          string `json:"cveID"`
				DataAggiunta string `json:"dateAdded"`
				Ransomware   string `json:"knownRansomwareCampaignUse"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(corpo, &grezzo); err != nil {
			return nil, fmt.Errorf("catalogo CISA KEV non interpretabile")
		}
		if len(grezzo.Voci) == 0 || len(grezzo.Voci) > maxVociKEV {
			return nil, fmt.Errorf("catalogo CISA KEV con %d voci (attese 1-%d)", len(grezzo.Voci), maxVociKEV)
		}
		c := &catalogoKEV{Versione: enrich.Tronca(grezzo.Versione, 40), Voci: map[string]voceKEV{}, Letto: adesso()}
		for _, v := range grezzo.Voci {
			id := strings.ToUpper(strings.TrimSpace(v.CVE))
			if !enrich.RegexCVE.MatchString(id) {
				continue
			}
			c.Voci[id] = voceKEV{Ransomware: strings.EqualFold(v.Ransomware, "Known"), DataAggiunta: enrich.Tronca(v.DataAggiunta, 40)}
		}
		if len(c.Voci) == 0 {
			return nil, fmt.Errorf("catalogo CISA KEV senza CVE valide")
		}
		return c, nil
	})
}
