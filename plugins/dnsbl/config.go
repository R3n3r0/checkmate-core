package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

type opzioni struct {
	listeIP, listeDominio []string
	risolvi               bool
	maxAsset, parall      int
	queryTimeout, timeout time.Duration
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	var o opzioni
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	var err error
	if o.listeIP, err = liste("ip_lists", cfg.ListeIP, listeIPDefault); err != nil {
		return o, err
	}
	if o.listeDominio, err = liste("domain_lists", cfg.ListeDominio, listeDominioDefault); err != nil {
		return o, err
	}
	o.risolvi = cfg.RisolviNomi
	if o.maxAsset, err = enrich.Intervallo("max_assets", cfg.MaxAsset, maxAssetDefault, 1, maxAssetMassimo); err != nil {
		return o, err
	}
	if o.parall, err = enrich.Intervallo("concurrency", cfg.Parallelismo, parallDefault, 1, parallMassimo); err != nil {
		return o, err
	}
	qt, err := enrich.Intervallo("query_timeout_ms", cfg.QueryTimeout, queryTimeoutDef, 1, queryTimeoutMax)
	if err != nil {
		return o, err
	}
	o.queryTimeout = time.Duration(qt) * time.Millisecond
	if o.timeout, err = enrich.Timeout(cfg.TimeoutMs); err != nil {
		return o, err
	}
	return o, nil
}

// liste valida i nomi delle zone. nil = default; una lista vuota esplicita
// ([]) spegne quel tipo di controllo.
func liste(campo string, v, def []string) ([]string, error) {
	if v == nil {
		return def, nil
	}
	if len(v) > maxListe {
		return nil, fmt.Errorf("%s: %d liste, massimo %d", campo, len(v), maxListe)
	}
	var out []string
	visti := map[string]bool{}
	for _, s := range v {
		if strings.TrimSpace(s) == "" {
			continue
		}
		z, ok := enrich.ValidaDominio(s)
		if !ok {
			return nil, fmt.Errorf("%s: %q non e' il nome di una zona DNS", campo, enrich.Tronca(s, 60))
		}
		if !visti[z] {
			visti[z] = true
			out = append(out, z)
		}
	}
	return out, nil
}
