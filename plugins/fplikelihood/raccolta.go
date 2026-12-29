package main

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"sort"
	"sync"
	"time"
)

// --- raccolta -------------------------------------------------------------

// Esito della raccolta per una fonte.
type esitoFonte struct {
	Nome      string `json:"source"`
	CVE       int    `json:"cves"`
	DallaRete int    `json:"fetched"`
	DaCache   int    `json:"cached"`
	Vecchie   int    `json:"stale"`
	Errori    int    `json:"errors"`
	Avviso    string `json:"warning,omitempty"`
}

// Raccogli porta in cache le CVE richieste di ogni fonte e ritorna i dati,
// fonte → CVE → dati. Una CVE che la fonte non ha potuto dare (errore di
// rete senza una copia in cache) manca dalla mappa e conta in Errori: il
// controllo non e' completo.
func (c *Client) Raccogli(ctx context.Context, perFonte map[string][]string, ttl time.Duration) (map[string]map[string]DatiCVE, []esitoFonte) {
	out := map[string]map[string]DatiCVE{}
	var esiti []esitoFonte
	nomi := make([]string, 0, len(perFonte))
	for n := range perFonte {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	for _, nome := range nomi {
		cves := perFonte[nome]
		es := esitoFonte{Nome: nome, CVE: len(cves)}
		dati := map[string]DatiCVE{}
		var mancanti []string
		vecchie := map[string]DatiCVE{}
		for _, cve := range cves {
			d, fresca, vecchia := dallaCache(nome, cve, ttl)
			switch {
			case fresca:
				dati[cve] = d
				es.DaCache++
			default:
				if vecchia {
					vecchie[cve] = d
				}
				mancanti = append(mancanti, cve)
			}
		}
		if len(mancanti) > 0 {
			nuovi, errs := c.scarica(ctx, nome, mancanti)
			for _, cve := range mancanti {
				if d, ok := nuovi[cve]; ok {
					dati[cve] = d
					inCache(nome, cve, d)
					es.DallaRete++
					continue
				}
				if d, ok := vecchie[cve]; ok {
					dati[cve] = d
					es.Vecchie++
					continue
				}
				es.Errori++
			}
			if len(errs) > 0 {
				es.Avviso = errs[0]
				if es.Vecchie > 0 {
					es.Avviso += fmt.Sprintf(" (usata la copia in cache per %d CVE)", es.Vecchie)
				}
			}
		}
		out[nome] = dati
		esiti = append(esiti, es)
	}
	return out, esiti
}

// scarica legge dalla rete le CVE indicate di una fonte. Gli errori sono
// gia' privi di URL.
func (c *Client) scarica(ctx context.Context, nome string, cves []string) (map[string]DatiCVE, []string) {
	out := map[string]DatiCVE{}
	var errs []string
	switch nome {
	case fonteDebian:
		base, err := enrich.BaseURL(EnvURLDebian, urlDebian)
		if err != nil {
			return nil, []string{err.Error()}
		}
		d, err := c.Debian(ctx, base, cves)
		if err != nil {
			return nil, []string{"Debian tracker: " + err.Error()}
		}
		return d, nil
	case fonteUbuntu, fonteRedHat:
		env, def, etichetta := EnvURLUbuntu, urlUbuntu, "Ubuntu OSV"
		leggi := c.Ubuntu
		if nome == fonteRedHat {
			env, def, etichetta = EnvURLRedHat, urlRedHat, "Red Hat VEX"
			leggi = c.RedHat
		}
		base, err := enrich.BaseURL(env, def)
		if err != nil {
			return nil, []string{err.Error()}
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, paralleli)
		for _, cve := range cves {
			if ctx.Err() != nil {
				mu.Lock()
				errs = append(errs, etichetta+": tempo esaurito")
				mu.Unlock()
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(cve string) {
				defer wg.Done()
				defer func() { <-sem }()
				d, err := leggi(ctx, base, cve)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if len(errs) < 5 {
						errs = append(errs, etichetta+" "+cve+": "+err.Error())
					}
					return
				}
				out[cve] = d
			}(cve)
		}
		wg.Wait()
		sort.Strings(errs)
	}
	return out, errs
}
