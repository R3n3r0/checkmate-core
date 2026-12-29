package main

import (
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	Rules              findingkit.Elenco[Regola] `json:"rules"`
	Disable            []string                  `json:"disable"`
	CVESpreadMinAssets int                       `json:"cve_spread_min_assets"`
	ExpectedInputs     int                       `json:"expected_inputs"`
}

const (
	maxMembriEvidenza  = 200
	maxMembriDettaglio = 10
	maxAssetEvidenza   = 50
)

func leggiConfig(raw json.RawMessage) ([]Regola, int, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return nil, 0, err
	}
	if len(c.Rules) > maxRegoleUtente {
		return nil, 0, fmt.Errorf("rules: al massimo %d regole", maxRegoleUtente)
	}
	if c.ExpectedInputs < 0 || c.ExpectedInputs > len(findingkit.PorteIngresso) {
		return nil, 0, fmt.Errorf("expected_inputs: fra 0 e %d", len(findingkit.PorteIngresso))
	}
	if c.CVESpreadMinAssets != 0 && (c.CVESpreadMinAssets < 2 || c.CVESpreadMinAssets > 10000) {
		return nil, 0, fmt.Errorf("cve_spread_min_assets: fra 2 e 10000")
	}
	incluse, err := caricaIncluse()
	if err != nil {
		return nil, 0, err
	}
	note := map[string]bool{}
	for _, r := range incluse {
		note[r.Name] = true
	}
	spente := map[string]bool{}
	for _, n := range c.Disable {
		if !note[n] {
			return nil, 0, fmt.Errorf("disable: regola inclusa %q sconosciuta", n)
		}
		spente[n] = true
	}
	utente := map[string]bool{}
	for i := range c.Rules {
		if err := c.Rules[i].prepara(); err != nil {
			return nil, 0, fmt.Errorf("rules[%d]: %w", i, err)
		}
		if utente[c.Rules[i].Name] {
			return nil, 0, fmt.Errorf("rules: nome %q ripetuto", c.Rules[i].Name)
		}
		utente[c.Rules[i].Name] = true
	}
	var regole []Regola
	for _, r := range incluse {
		if spente[r.Name] || utente[r.Name] {
			continue
		}
		if r.Name == "cve-spread" && c.CVESpreadMinAssets > 0 {
			r.MinAssets = c.CVESpreadMinAssets
		}
		regole = append(regole, r)
	}
	regole = append(regole, c.Rules...)
	return regole, c.ExpectedInputs, nil
}
