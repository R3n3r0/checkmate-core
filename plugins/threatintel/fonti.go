package main

import (
	"context"
	"fmt"
	"net/http"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// Osservazione e' l'esito di una fonte per un asset.
type Osservazione struct {
	Fonte    string
	Trovato  bool
	Gravita  plugincontract.Severity
	Sintesi  string
	Evidence map[string]any
	Rif      []string
}

type fonti struct {
	hc                                 *http.Client
	urlhaus, threatfox, otx            string
	abuseipdb, vt                      string
	chiaveAbuse, chiaveOTX             string
	chiaveAbuseIPDB, chiaveVT          string
	abuseEta, abusePunteggio, vtMotori int
	richieste                          int
}

func (f *fonti) chiama(ctx context.Context, lim *enrich.Limitatore, req *http.Request) ([]byte, int, error) {
	if err := lim.Attendi(ctx); err != nil {
		return nil, 0, err
	}
	f.richieste++
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "checkmate-threat-intel/0.1")
	corpo, st, err := enrich.Leggi(f.hc, req, maxRisposta)
	if err != nil && (st == http.StatusUnauthorized || st == http.StatusForbidden) {
		return nil, st, fmt.Errorf("chiave rifiutata (status %d): controlla la variabile indicata in configurazione", st)
	}
	if st == http.StatusTooManyRequests {
		return nil, st, fmt.Errorf("limite di richieste superato (status 429)")
	}
	return corpo, st, err
}

func nuoveFonti(o opzioni) (*fonti, error) {
	f := &fonti{
		hc: enrich.Client(), chiaveAbuse: o.chiaveAbuse, chiaveOTX: o.chiaveOTX,
		chiaveAbuseIPDB: o.chiaveAbuseIPDB, chiaveVT: o.chiaveVT,
		abuseEta: o.abuseEta, abusePunteggio: o.abusePunteggio, vtMotori: o.vtMotori,
	}
	var err error
	if f.urlhaus, err = enrich.BaseURL(EnvURLURLhaus, urlURLhaus); err != nil {
		return nil, err
	}
	if f.threatfox, err = enrich.BaseURL(EnvURLThreatFox, urlThreatFox); err != nil {
		return nil, err
	}
	if f.otx, err = enrich.BaseURL(EnvURLOTX, urlOTX); err != nil {
		return nil, err
	}
	if f.abuseipdb, err = enrich.BaseURL(EnvURLAbuseIPDB, urlAbuseIPDB); err != nil {
		return nil, err
	}
	if f.vt, err = enrich.BaseURL(EnvURLVT, urlVT); err != nil {
		return nil, err
	}
	return f, nil
}

func chiavi(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
