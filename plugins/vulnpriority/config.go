package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	// MinDecision e' la decisione minima per cui si emette un finding ssvc.
	// Default attend.
	MinDecision string `json:"min_decision"`
	// MissionImpact e' il livello di Mission & Well-being degli asset che
	// non ne hanno uno. Default medium.
	MissionImpact string `json:"mission_impact"`
	// AssetMission assegna il livello per pattern di asset ("glob=livello").
	AssetMission consegna.Mappa `json:"asset_mission"`
	// UseAssetMeta usa la criticita' della pagina Asset per gli asset senza
	// pattern. Default true.
	UseAssetMeta *bool `json:"use_asset_meta"`
	// UseCISAKEV usa il catalogo CISA KEV. Default true.
	UseCISAKEV *bool `json:"use_cisa_kev"`
	// VulnCheckTokenEnv e' il NOME della variabile con il token VulnCheck.
	// Vuoto = VulnCheck KEV non usato.
	VulnCheckTokenEnv string `json:"vulncheck_token_env"`
	ExpectedInputs    int    `json:"expected_inputs"`
	MaxCVEs           int    `json:"max_cves"`
	CacheTTL          int    `json:"cache_ttl_minutes"`
	TimeoutMs         int    `json:"timeout_ms"`
}

const (
	maxCVEDefault  = 500
	maxCVEMassimo  = 5000
	ttlDefault     = 1440 // minuti: VulnCheck pubblica il backup una volta al giorno
	ttlMassimo     = 2880
	maxPatternMiss = 200
	maxMembri      = 200
	maxDettaglio   = 10
)

// impostazioni e' la config validata.
type impostazioni struct {
	minDec   string
	missione string
	pattern  map[string]string
	usaMeta  bool
	usaKEV   bool
	tokenEnv string
	attesi   int
	maxCVE   int
	ttl      time.Duration
	timeout  time.Duration
	meta     map[string]plugincontract.AssetMeta
	tokenVC  string
}

func leggiConfig(raw json.RawMessage) (impostazioni, error) {
	var c config
	if err := findingkit.LeggiConfig(raw, &c); err != nil {
		return impostazioni{}, err
	}
	var imp impostazioni
	var err error
	if imp.minDec, err = LeggiDecisione("min_decision", c.MinDecision, decAttend); err != nil {
		return imp, err
	}
	if imp.missione, err = LeggiMissione("mission_impact", c.MissionImpact, missioneMedia); err != nil {
		return imp, err
	}
	if len(c.AssetMission) > maxPatternMiss {
		return imp, fmt.Errorf("asset_mission: al massimo %d pattern", maxPatternMiss)
	}
	imp.pattern = map[string]string{}
	for k, v := range c.AssetMission {
		if k == "" || len(k) > 255 || strings.ContainsAny(k, "\r\n") {
			return imp, fmt.Errorf("asset_mission: pattern %q non valido", enrich.Tronca(k, 40))
		}
		m, err := LeggiMissione("asset_mission."+enrich.Tronca(k, 40), v, "")
		if err != nil || m == "" {
			return imp, fmt.Errorf("asset_mission: livello %q per %q non valido (low, medium, high)", enrich.Tronca(v, 20), enrich.Tronca(k, 40))
		}
		imp.pattern[k] = m
	}
	imp.usaMeta = c.UseAssetMeta == nil || *c.UseAssetMeta
	imp.usaKEV = c.UseCISAKEV == nil || *c.UseCISAKEV
	if n := strings.TrimSpace(c.VulnCheckTokenEnv); n != "" {
		if !consegna.NomeVariabileValido(n) {
			return imp, fmt.Errorf("vulncheck_token_env deve essere il nome di una variabile d'ambiente, non il suo valore")
		}
		imp.tokenEnv = n
	}
	if c.ExpectedInputs < 0 || c.ExpectedInputs > len(findingkit.PorteIngresso) {
		return imp, fmt.Errorf("expected_inputs: fra 0 e %d", len(findingkit.PorteIngresso))
	}
	imp.attesi = c.ExpectedInputs
	if imp.maxCVE, err = enrich.Intervallo("max_cves", c.MaxCVEs, maxCVEDefault, 1, maxCVEMassimo); err != nil {
		return imp, err
	}
	ttl, err := enrich.Intervallo("cache_ttl_minutes", c.CacheTTL, ttlDefault, 1, ttlMassimo)
	if err != nil {
		return imp, err
	}
	imp.ttl = time.Duration(ttl) * time.Minute
	if imp.timeout, err = enrich.Timeout(c.TimeoutMs); err != nil {
		return imp, err
	}
	return imp, nil
}

// missioneDi sceglie il livello di Mission & Well-being dell'asset: il
// pattern piu' specifico che corrisponde all'asset o al suo host, poi la
// criticita' della pagina Asset, poi il default. Ritorna anche la fonte.
func (imp impostazioni) missioneDi(asset string) (string, string) {
	h := findingkit.Host(asset)
	scelto, spec := "", -1
	for pat := range imp.pattern {
		if !findingkit.Glob(pat, asset) && !findingkit.Glob(pat, h) {
			continue
		}
		s := findingkit.Specificita(pat)
		if s > spec || (s == spec && pat < scelto) {
			scelto, spec = pat, s
		}
	}
	if spec >= 0 {
		return imp.pattern[scelto], "asset_mission:" + scelto
	}
	if imp.usaMeta {
		if m, ok := imp.meta[plugincontract.HostOf(asset)]; ok {
			if l := missioneDaCriticita(m.Criticality); l != "" {
				return l, "asset_meta:" + m.Criticality
			}
		}
	}
	return imp.missione, "default"
}
