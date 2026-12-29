package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	SeverityWeights    map[string]float64 `json:"severity_weights"`
	KEVFactor          float64            `json:"kev_factor"`
	ExploitFactor      float64            `json:"exploit_factor"`
	ExposureOpenPort   float64            `json:"exposure_open_port"`
	ExposureInternet   float64            `json:"exposure_internet"`
	AssetCriticality   map[string]float64 `json:"asset_criticality"`
	DefaultCriticality float64            `json:"default_criticality"`
	Thresholds         map[string]float64 `json:"thresholds"`
	ExpectedInputs     int                `json:"expected_inputs"`
	Top                int                `json:"top"`
	// UseAssetMeta usa la criticità della pagina Asset per gli host senza
	// un pattern in asset_criticality. Default true.
	UseAssetMeta *bool `json:"use_asset_meta"`
	// AssetMetaWeights è il peso di ogni criticità della pagina Asset.
	AssetMetaWeights map[string]float64 `json:"asset_meta_weights"`
}

const (
	maxCriticita = 100
	maxPeso      = 100
	maxFattore   = 10
	maxRegole    = 500
	topDefault   = 1000
	maxTop       = findingkit.MaxFinding
	maxTopAsset  = 5
	quotaAltri   = 0.1
	kindInternet = "internet-exposure"
	kindPorta    = "open-port"
)

var pesiDefault = map[plugincontract.Severity]float64{
	plugincontract.SeverityInfo: 0, plugincontract.SeverityLow: 1, plugincontract.SeverityMedium: 4,
	plugincontract.SeverityHigh: 7, plugincontract.SeverityCritical: 10,
}

// pesiMetaDefault sono i pesi delle criticità della pagina Asset: medium
// vale come un host senza criticità, critical come la voce "produzione"
// degli esempi.
var pesiMetaDefault = map[string]float64{"low": 0.5, "medium": 1, "high": 2, "critical": 3}

// soglieDefault sono tarate sui pesi: un finding medium o high da solo dà un
// asset medium, un critical da solo high, e un high sfruttato o esposto (×2)
// sale a high; per critical servono un critical sfruttato ed esposto
// (10 × 2 × 1,5) o più problemi gravi insieme.
var soglieDefault = map[plugincontract.Severity]float64{
	plugincontract.SeverityLow: 1, plugincontract.SeverityMedium: 4,
	plugincontract.SeverityHigh: 10, plugincontract.SeverityCritical: 30,
}

// parametri è la config validata, con i default applicati.
type parametri struct {
	pesi      map[plugincontract.Severity]float64
	kev       float64
	exploit   float64
	espPorta  float64
	espNet    float64
	criticita map[string]float64
	critBase  float64
	soglie    map[plugincontract.Severity]float64
	attesi    int
	top       int
	usaMeta   bool
	pesiMeta  map[string]float64
	// meta sono i metadati degli host passati dall'host (Input.AssetMeta).
	meta map[string]plugincontract.AssetMeta
}

func leggiConfig(raw json.RawMessage) (parametri, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return parametri{}, err
	}
	p := parametri{
		pesi: map[plugincontract.Severity]float64{}, kev: 2, exploit: 1.5, espPorta: 1.5, espNet: 2,
		criticita: c.AssetCriticality, critBase: 1, soglie: map[plugincontract.Severity]float64{},
		attesi: c.ExpectedInputs, top: topDefault,
		usaMeta: c.UseAssetMeta == nil || *c.UseAssetMeta, pesiMeta: map[string]float64{},
	}
	for k, v := range pesiMetaDefault {
		p.pesiMeta[k] = v
	}
	for k, v := range c.AssetMetaWeights {
		if _, ok := pesiMetaDefault[k]; !ok {
			return p, fmt.Errorf("asset_meta_weights: criticità sconosciuta %q (low, medium, high, critical)", k)
		}
		if v < 0 || v > maxCriticita {
			return p, fmt.Errorf("asset_meta_weights.%s: deve stare fra 0 e %d", k, maxCriticita)
		}
		p.pesiMeta[k] = v
	}
	for k, v := range pesiDefault {
		p.pesi[k] = v
	}
	for k, v := range c.SeverityWeights {
		g, ok := findingkit.Gravita(k)
		if !ok {
			return p, fmt.Errorf("severity_weights: gravità sconosciuta %q", k)
		}
		if v < 0 || v > maxPeso {
			return p, fmt.Errorf("severity_weights.%s: deve stare fra 0 e %d", k, maxPeso)
		}
		p.pesi[g] = v
	}
	fattore := func(nome string, v float64, dst *float64) error {
		if v == 0 {
			return nil
		}
		if v < 1 || v > maxFattore {
			return fmt.Errorf("%s: deve stare fra 1 e %d", nome, maxFattore)
		}
		*dst = v
		return nil
	}
	if err := fattore("kev_factor", c.KEVFactor, &p.kev); err != nil {
		return p, err
	}
	if err := fattore("exploit_factor", c.ExploitFactor, &p.exploit); err != nil {
		return p, err
	}
	if err := fattore("exposure_open_port", c.ExposureOpenPort, &p.espPorta); err != nil {
		return p, err
	}
	if err := fattore("exposure_internet", c.ExposureInternet, &p.espNet); err != nil {
		return p, err
	}
	if len(c.AssetCriticality) > maxRegole {
		return p, fmt.Errorf("asset_criticality: al massimo %d voci", maxRegole)
	}
	for k, v := range c.AssetCriticality {
		if strings.TrimSpace(k) == "" || len(k) > 255 {
			return p, fmt.Errorf("asset_criticality: pattern vuoto o troppo lungo")
		}
		if v < 0 || v > maxCriticita {
			return p, fmt.Errorf("asset_criticality[%q]: deve stare fra 0 e %d", k, maxCriticita)
		}
	}
	if c.DefaultCriticality != 0 {
		if c.DefaultCriticality < 0 || c.DefaultCriticality > maxCriticita {
			return p, fmt.Errorf("default_criticality: deve stare fra 0 e %d", maxCriticita)
		}
		p.critBase = c.DefaultCriticality
	}
	for k, v := range soglieDefault {
		p.soglie[k] = v
	}
	for k, v := range c.Thresholds {
		g, ok := findingkit.Gravita(k)
		if !ok || g == plugincontract.SeverityInfo {
			return p, fmt.Errorf("thresholds: chiave %q non valida (low, medium, high, critical)", k)
		}
		if v <= 0 {
			return p, fmt.Errorf("thresholds.%s: deve essere positiva", k)
		}
		p.soglie[g] = v
	}
	if !(p.soglie["low"] <= p.soglie["medium"] && p.soglie["medium"] <= p.soglie["high"] && p.soglie["high"] <= p.soglie["critical"]) {
		return p, fmt.Errorf("thresholds: devono crescere da low a critical")
	}
	if c.ExpectedInputs < 0 || c.ExpectedInputs > len(findingkit.PorteIngresso) {
		return p, fmt.Errorf("expected_inputs: fra 0 e %d", len(findingkit.PorteIngresso))
	}
	if c.Top != 0 {
		if c.Top < 1 || c.Top > maxTop {
			return p, fmt.Errorf("top: fra 1 e %d", maxTop)
		}
		p.top = c.Top
	}
	return p, nil
}
