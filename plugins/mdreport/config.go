package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

type config struct {
	// Formato: markdown (default) o text.
	Formato string `json:"format"`
	// Titolo del report.
	Titolo string `json:"title"`
	// TopN e' quanti finding mostrare nella sezione dei piu' gravi
	// (0 = default 10, -1 = sezione assente).
	TopN int `json:"top_n"`
	// PerAsset raggruppa i finding per asset (default true).
	PerAsset *bool `json:"group_by_asset"`
	// MaxAsset e MaxPerAsset limitano la sezione per asset.
	MaxAsset    int `json:"max_assets"`
	MaxPerAsset int `json:"max_per_asset"`
	// Dettaglio aggiunge il detail (troncato) ai finding della sezione per asset.
	Dettaglio bool `json:"include_detail"`
	// Soglia minima di gravita'.
	Soglia string `json:"min_severity"`
}

const (
	topDefault         = 10
	topMassimo         = 100
	maxAssetDefault    = 50
	maxAssetMassimo    = 500
	perAssetDefault    = 20
	perAssetMassimo    = 200
	maxDettaglio       = 300
	maxTitoloReport    = 200
	titoloDefault      = "Report dei finding"
	formatoMarkdown    = "markdown"
	formatoTesto       = "text"
	maxTitoloInTabella = 120
)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if err := consegna.LeggiConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Formato)) {
	case "", formatoMarkdown, "md":
		cfg.Formato = formatoMarkdown
	case formatoTesto, "txt", "plain":
		cfg.Formato = formatoTesto
	default:
		return cfg, fmt.Errorf("format %q non valido (markdown o text)", cfg.Formato)
	}
	if cfg.TopN == 0 {
		cfg.TopN = topDefault
	}
	if cfg.TopN < -1 || cfg.TopN > topMassimo {
		return cfg, fmt.Errorf("top_n %d fuori scala (-1-%d)", cfg.TopN, topMassimo)
	}
	if cfg.MaxAsset == 0 {
		cfg.MaxAsset = maxAssetDefault
	}
	if cfg.MaxAsset < 1 || cfg.MaxAsset > maxAssetMassimo {
		return cfg, fmt.Errorf("max_assets %d fuori scala (1-%d)", cfg.MaxAsset, maxAssetMassimo)
	}
	if cfg.MaxPerAsset == 0 {
		cfg.MaxPerAsset = perAssetDefault
	}
	if cfg.MaxPerAsset < 1 || cfg.MaxPerAsset > perAssetMassimo {
		return cfg, fmt.Errorf("max_per_asset %d fuori scala (1-%d)", cfg.MaxPerAsset, perAssetMassimo)
	}
	cfg.Titolo = consegna.Tronca(consegna.Pulisci(cfg.Titolo), maxTitoloReport)
	if cfg.Titolo == "" {
		cfg.Titolo = titoloDefault
	}
	return cfg, nil
}
