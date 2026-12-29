package main

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// --- Vulnrichment (ADP della CISA) -------------------------------------------

// recordADP e' l'esito della lettura di una CVE: Punti nil se l'ADP non ha
// SSVC per quella CVE (record assente o senza la metrica).
type recordADP struct {
	Punti *PuntiSSVC
	Letto time.Time
}

var (
	muADP    sync.Mutex
	cacheADP = map[string]recordADP{} // URL base + CVE -> record
)

// percorsoVulnrichment e' il percorso del record nel repository, come in
// cvelistV5: CVE-2024-21412 sta in 2024/21xxx/, CVE-2024-0001 in 2024/0xxx/.
func percorsoVulnrichment(cve string) (string, error) {
	parti := strings.Split(cve, "-")
	if len(parti) != 3 || !enrich.RegexCVE.MatchString(cve) {
		return "", fmt.Errorf("CVE %q non canonica", cve)
	}
	n, err := strconv.Atoi(parti[2])
	if err != nil {
		return "", fmt.Errorf("CVE %q non canonica", cve)
	}
	return fmt.Sprintf("/%s/%dxxx/%s.json", parti[1], n/1000, cve), nil
}

// ADP ritorna i punti SSVC della CISA per le CVE indicate, dalla cache o da
// Vulnrichment. Un 404 vuol dire che la CISA non ha arricchito la CVE: non
// e' un errore, la CVE resta senza punti. Ogni altro errore lo e', e il
// chiamante non emette findings.
func ADP(ctx context.Context, cves []string, ttl time.Duration) (map[string]*PuntiSSVC, []string, error) {
	base, err := enrich.BaseURL(EnvURLVulnrichment, urlVulnrichment)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]*PuntiSSVC{}
	var daLeggere []string
	muADP.Lock()
	for _, c := range cves {
		if r, ok := cacheADP[base+"\x00"+c]; ok && adesso().Sub(r.Letto) < ttl {
			out[c] = r.Punti
			continue
		}
		daLeggere = append(daLeggere, c)
	}
	muADP.Unlock()

	var (
		mu      sync.Mutex
		avvisi  []string
		primo   error
		wg      sync.WaitGroup
		coda    = make(chan string)
		cliente = enrich.Client()
	)
	for i := 0; i < concorrenzaADP; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range coda {
				p, avviso, err := leggiADP(ctx, cliente, base, c)
				mu.Lock()
				switch {
				case err != nil:
					if primo == nil {
						primo = err
					}
				default:
					out[c] = p
					if avviso != "" && len(avvisi) < 20 {
						avvisi = append(avvisi, avviso)
					}
				}
				mu.Unlock()
				if err == nil {
					muADP.Lock()
					if len(cacheADP) >= maxCacheADP {
						cacheADP = map[string]recordADP{}
					}
					cacheADP[base+"\x00"+c] = recordADP{Punti: p, Letto: adesso()}
					muADP.Unlock()
				}
			}
		}()
	}
	for _, c := range daLeggere {
		mu.Lock()
		fermo := primo != nil
		mu.Unlock()
		if fermo || ctx.Err() != nil {
			break
		}
		coda <- c
	}
	close(coda)
	wg.Wait()
	if primo != nil {
		return nil, avvisi, primo
	}
	if err := ctx.Err(); err != nil {
		return nil, avvisi, fmt.Errorf("tempo scaduto leggendo Vulnrichment")
	}
	return out, avvisi, nil
}

// leggiADP scarica e interpreta un record. L'avviso segnala un record letto
// ma con una metrica SSVC non interpretabile.
func leggiADP(ctx context.Context, hc *http.Client, base, cve string) (*PuntiSSVC, string, error) {
	p, err := percorsoVulnrichment(cve)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
	if err != nil {
		return nil, "", fmt.Errorf("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-vuln-priority-intel/"+versione)
	corpo, _, err := enrich.Leggi(hc, req, maxRecordCVE)
	if err != nil {
		if enrich.StatusDi(err) == http.StatusNotFound {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("Vulnrichment per %s: %v", cve, err)
	}
	punti, avviso := PuntiDaRecord(corpo)
	if avviso != "" {
		avviso = cve + ": " + avviso
	}
	return punti, avviso, nil
}
