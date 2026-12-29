package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

type config struct {
	PaesiAmmessi []string `json:"allowed_countries"`
	ASNAmmessi   []int64  `json:"allowed_asns"`
	// FontePaese: "rir" (default, paese di registrazione) o "geo".
	FontePaese  string `json:"country_source"`
	RisolviNomi *bool  `json:"resolve_hostnames"`
	Severity    string `json:"severity"`
	MaxAsset    int    `json:"max_assets"`
	TimeoutMs   int    `json:"timeout_ms"`
}

type opzioni struct {
	paesi   map[string]bool
	asn     map[int64]bool
	geo     bool
	risolvi bool
	sev     plugincontract.Severity
	max     int
	timeout time.Duration
}

var codicePaese = regexp.MustCompile(`^[A-Z]{2}$`)

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	o := opzioni{risolvi: true}
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	if len(cfg.PaesiAmmessi) > maxRegole || len(cfg.ASNAmmessi) > maxRegole {
		return o, fmt.Errorf("troppi paesi o ASN ammessi (massimo %d)", maxRegole)
	}
	for _, p := range cfg.PaesiAmmessi {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !codicePaese.MatchString(p) {
			return o, fmt.Errorf("allowed_countries: %q non e' un codice ISO a due lettere", enrich.Tronca(p, 10))
		}
		if o.paesi == nil {
			o.paesi = map[string]bool{}
		}
		o.paesi[p] = true
	}
	for _, a := range cfg.ASNAmmessi {
		if a < 1 || a > 4294967295 {
			return o, fmt.Errorf("allowed_asns: %d non e' un ASN valido", a)
		}
		if o.asn == nil {
			o.asn = map[int64]bool{}
		}
		o.asn[a] = true
	}
	switch cfg.FontePaese {
	case "", "rir":
	case "geo":
		o.geo = true
	default:
		return o, fmt.Errorf("country_source %q non valido (rir o geo)", cfg.FontePaese)
	}
	if cfg.RisolviNomi != nil {
		o.risolvi = *cfg.RisolviNomi
	}
	var err error
	if o.sev, err = enrich.LeggiGravita("severity", cfg.Severity, plugincontract.SeverityMedium); err != nil {
		return o, err
	}
	if o.max, err = enrich.Intervallo("max_assets", cfg.MaxAsset, maxAssetDefault, 1, maxAssetMassimo); err != nil {
		return o, err
	}
	if o.timeout, err = enrich.Timeout(cfg.TimeoutMs); err != nil {
		return o, err
	}
	return o, nil
}
