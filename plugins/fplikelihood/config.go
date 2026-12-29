package main

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
	"strings"
	"time"
)

// VoceAsset e' una voce di assets: la distribuzione degli host che non hanno
// un inventario.
type VoceAsset struct {
	Asset  string `json:"asset"`
	Distro string `json:"distro"`
}

type config struct {
	Sources        []string                     `json:"sources"`
	Kinds          []string                     `json:"kinds"`
	Assets         findingkit.Elenco[VoceAsset] `json:"assets"`
	Products       map[string]string            `json:"products"`
	MinLikelihood  float64                      `json:"min_likelihood"`
	UseBanners     *bool                        `json:"use_banners"`
	RequirePackage bool                         `json:"require_packages"`
	ExpectedInputs int                          `json:"expected_inputs"`
	MaxCVEs        int                          `json:"max_cves"`
	CacheTTL       int                          `json:"cache_ttl_minutes"`
	TimeoutMs      int                          `json:"timeout_ms"`
}

type parametri struct {
	fonti   map[string]bool
	kinds   map[string]bool
	ctx     opzioniContesto
	minimo  float64
	richPkg bool
	attesi  int
	maxCVE  int
	ttl     time.Duration
	timeout time.Duration
}

func leggiConfig(raw json.RawMessage) (parametri, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return parametri{}, err
	}
	p := parametri{fonti: map[string]bool{}, kinds: map[string]bool{}, minimo: probMinDefault, richPkg: c.RequirePackage}
	if len(c.Sources) == 0 {
		c.Sources = []string{fonteDebian, fonteUbuntu, fonteRedHat}
	}
	for _, s := range c.Sources {
		switch s {
		case fonteDebian, fonteUbuntu, fonteRedHat:
			p.fonti[s] = true
		default:
			return p, fmt.Errorf("sources: fonte %q sconosciuta (debian, ubuntu, redhat)", s)
		}
	}
	if len(c.Kinds) == 0 {
		c.Kinds = kindDefault
	}
	if len(c.Kinds) > 20 {
		return p, fmt.Errorf("kinds: al massimo 20")
	}
	for _, k := range c.Kinds {
		if kindDerivato(k) {
			return p, fmt.Errorf("kinds: %q è un kind derivato, non una vulnerabilità", k)
		}
		if k == "" || len(k) > 64 || strings.ToLower(k) != k || strings.ContainsAny(k, " /") {
			return p, fmt.Errorf("kinds: %q non è un kind in kebab-case", k)
		}
		p.kinds[k] = true
	}
	if len(c.Assets) > maxRegoleAsset {
		return p, fmt.Errorf("assets: al massimo %d voci", maxRegoleAsset)
	}
	for i, a := range c.Assets {
		pat := strings.TrimSpace(a.Asset)
		if pat == "" || len(pat) > 255 {
			return p, fmt.Errorf("assets[%d]: asset vuoto o troppo lungo", i)
		}
		d, err := ParseDistro(a.Distro)
		if err != nil {
			return p, fmt.Errorf("assets[%d]: %v", i, err)
		}
		p.ctx.assets = append(p.ctx.assets, regolaAsset{Pattern: pat, Distro: d})
	}
	if len(c.Products) > maxProdotti {
		return p, fmt.Errorf("products: al massimo %d voci", maxProdotti)
	}
	p.ctx.prodotti = map[string]string{}
	for k, v := range c.Products {
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if k == "" || len(k) > 128 {
			return p, fmt.Errorf("products: prodotto vuoto o troppo lungo")
		}
		if !regexNome.MatchString(v) || len(v) > 128 {
			return p, fmt.Errorf("products[%q]: %q non è il nome di un pacchetto sorgente", k, v)
		}
		p.ctx.prodotti[k] = v
	}
	p.ctx.banner = c.UseBanners == nil || *c.UseBanners
	if c.MinLikelihood != 0 {
		if c.MinLikelihood < 0.5 || c.MinLikelihood > 0.99 {
			return p, fmt.Errorf("min_likelihood: fra 0.5 e 0.99")
		}
		p.minimo = c.MinLikelihood
	}
	if c.ExpectedInputs < 0 || c.ExpectedInputs > len(findingkit.PorteIngresso) {
		return p, fmt.Errorf("expected_inputs: fra 0 e %d", len(findingkit.PorteIngresso))
	}
	p.attesi = c.ExpectedInputs
	var err error
	if p.maxCVE, err = enrich.Intervallo("max_cves", c.MaxCVEs, cveDefault, 1, cveMassimo); err != nil {
		return p, err
	}
	ttl, err := enrich.Intervallo("cache_ttl_minutes", c.CacheTTL, ttlDefault, 1, ttlMassimo)
	if err != nil {
		return p, err
	}
	p.ttl = time.Duration(ttl) * time.Minute
	p.timeout = timeoutDefault
	if c.TimeoutMs != 0 {
		t := time.Duration(c.TimeoutMs) * time.Millisecond
		if c.TimeoutMs < 1000 || t > timeoutMassimo {
			return p, fmt.Errorf("timeout_ms: fra 1000 e %d", timeoutMassimo.Milliseconds())
		}
		p.timeout = t
	}
	return p, nil
}
