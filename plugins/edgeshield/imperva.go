package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlImperva   = "https://my.imperva.com/api/integration/v1/ips"
	envImperva   = "EDGESHIELD_IMPERVA_URL"
	ttlImperva   = 24 * time.Hour
	maxImperva   = 1 << 20
	maxPrefImp   = 500
	dataSnapImp  = "2026-11"
	minBitsImpV4 = 12
	minBitsImpV6 = 24
)

// snapshotImperva sono gli intervalli pubblicati da Imperva (documentazione
// "Imperva IP ranges"), usati quando l'API non risponde.
var snapshotImperva = []string{
	"199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22", "185.11.124.0/22",
	"192.230.64.0/18", "45.64.64.0/22", "107.154.0.0/16", "45.60.0.0/16", "45.223.0.0/16", "131.125.128.0/17",
	"2a02:e980::/29",
}

var (
	muImperva    sync.Mutex
	cacheImperva []netip.Prefix
	lettoImperva time.Time
)

// intervalliImperva chiede l'elenco all'API pubblica (POST resp_format=json,
// senza chiave). Non fallisce: ripiega sulla cache e poi sullo snapshot, con
// un avviso.
func intervalliImperva(ctx context.Context, offline bool) ([]netip.Prefix, string) {
	snap := prefissi(snapshotImperva)
	if offline {
		return snap, ""
	}
	muImperva.Lock()
	defer muImperva.Unlock()
	if cacheImperva != nil && time.Since(lettoImperva) < ttlImperva {
		return cacheImperva, ""
	}
	l, err := scaricaImperva(ctx)
	if err != nil {
		if cacheImperva != nil {
			return cacheImperva, "intervalli Imperva non aggiornati (" + err.Error() + "): uso la copia in memoria"
		}
		return snap, "intervalli Imperva non scaricati (" + err.Error() + "): uso lo snapshot " + dataSnapImp
	}
	cacheImperva, lettoImperva = l, time.Now()
	return l, ""
}

func scaricaImperva(ctx context.Context) ([]netip.Prefix, error) {
	base, err := enrich.BaseURL(envImperva, urlImperva)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, strings.NewReader(url.Values{"resp_format": {"json"}}.Encode()))
	if err != nil {
		return nil, fmt.Errorf("URL non valida")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(enrich.Client(), req, maxImperva)
	if err != nil {
		return nil, fmt.Errorf("%s", enrich.Tronca(err.Error(), 120))
	}
	var r struct {
		V4  []string `json:"ipRanges"`
		V6  []string `json:"ipv6Ranges"`
		Res int      `json:"res"`
	}
	if err := json.Unmarshal(corpo, &r); err != nil || r.Res != 0 {
		return nil, fmt.Errorf("risposta non interpretabile")
	}
	l := prefissi(append(r.V4, r.V6...))
	if len(l) == 0 {
		return nil, fmt.Errorf("nessun intervallo valido")
	}
	return l, nil
}

// prefissi valida i prefissi: niente intervalli troppo larghi (una fonte
// compromessa non deve poter dichiarare "Imperva" mezza Internet).
func prefissi(l []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range l {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() && p.Bits() < minBitsImpV4 || !p.Addr().Is4() && p.Bits() < minBitsImpV6 {
			continue
		}
		out = append(out, p)
		if len(out) >= maxPrefImp {
			break
		}
	}
	return out
}
