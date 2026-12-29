package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	// Fonti: defender, intune.
	Fonti []string `json:"providers"`
	// Tenant, ClientID e SegretoEnv sono l'app Entra ID (client
	// credentials); il segreto arriva dalla variabile d'ambiente nominata.
	Tenant     string `json:"tenant_id"`
	ClientID   string `json:"client_id"`
	SegretoEnv string `json:"client_secret_env"`
	// Regione della API di Defender: global (default), eu, us, uk.
	Regione string `json:"defender_region"`
	// HostPath e' il campo dell'host negli oggetti di discovered.
	HostPath string `json:"host_path"`
	// Escludi sono glob di host da non valutare (stampanti, appliance).
	Escludi []string `json:"exclude"`
	// Soglie in giorni.
	GiorniEDR int `json:"edr_stale_days"`
	GiorniMDM int `json:"mdm_stale_days"`
	// RichiediMDM fa emettere mdm/missing per gli host fuori da Intune.
	RichiediMDM bool `json:"require_mdm"`
	// SoloIPScoperti: un host con il solo IP che nessun dispositivo riporta
	// e' scoperto invece che incerto.
	SoloIPScoperti bool `json:"ip_only_uncovered"`
	// ComputerStantii valuta anche i computer di AD stantii o disabilitati.
	ComputerStantii bool `json:"include_stale_computers"`
	ExpectedInputs  int  `json:"expected_inputs"`
	MaxScoperti     int  `json:"max_discovered"`
	MaxDispositivi  int  `json:"max_devices"`
	TimeoutMs       int  `json:"timeout_ms"`
}

const (
	kind = "endpoint-coverage"

	fonteDefender = "defender"
	fonteIntune   = "intune"

	edrDefault         = 7
	mdmDefault         = 30
	maxScopertiDefault = 50000
	maxScopertiMassimo = 200000
	maxDispositiviDef  = 200000
	maxDispositiviMax  = 1000000
	timeoutDefault     = time.Minute
	timeoutMassimo     = 5 * time.Minute
	durataMassima      = 20 * time.Minute
	maxEsclusioni      = 200
)

var fontiNote = []string{fonteDefender, fonteIntune}

var (
	reGUID       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reTenant     = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$`)
	reEsclusione = regexp.MustCompile(`^[A-Za-z0-9.*?:_-]{1,253}$`)
)

type opzioni struct {
	cfg            config
	fonti          map[string]bool
	segreto        string
	regione        string
	giorniEDR      int
	giorniMDM      int
	maxScoperti    int
	maxDispositivi int
	timeout        time.Duration
}

// leggiConfig valida la config senza leggere il segreto: e' la stessa
// validazione che fanno gli esempi del manifest.
func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Fonti) == 0 {
		return cfg, fmt.Errorf("providers mancante: indica almeno una fonte (%s)", strings.Join(fontiNote, ", "))
	}
	visti := map[string]bool{}
	for _, f := range cfg.Fonti {
		if !contiene(fontiNote, f) {
			return cfg, fmt.Errorf("fonte %q sconosciuta (%s)", findingkit.Tronca(f, 30), strings.Join(fontiNote, ", "))
		}
		if visti[f] {
			return cfg, fmt.Errorf("fonte %q ripetuta", f)
		}
		visti[f] = true
	}
	if cfg.RichiediMDM && !visti[fonteIntune] {
		return cfg, fmt.Errorf("require_mdm richiede la fonte intune")
	}
	cfg.Tenant = strings.TrimSpace(cfg.Tenant)
	if !reGUID.MatchString(cfg.Tenant) && !reTenant.MatchString(cfg.Tenant) {
		return cfg, fmt.Errorf("tenant_id non valido: atteso il GUID o il dominio del tenant")
	}
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if !reGUID.MatchString(cfg.ClientID) {
		return cfg, fmt.Errorf("client_id non valido: atteso il GUID dell'app")
	}
	if strings.TrimSpace(cfg.SegretoEnv) == "" {
		return cfg, fmt.Errorf("client_secret_env mancante: indica il nome della variabile d'ambiente con il segreto dell'app")
	}
	switch cfg.Regione {
	case "":
		cfg.Regione = "global"
	case "global", "eu", "us", "uk":
	default:
		return cfg, fmt.Errorf("defender_region %q non valida (global, eu, us, uk)", cfg.Regione)
	}
	if len(cfg.Escludi) > maxEsclusioni {
		return cfg, fmt.Errorf("exclude: al massimo %d voci", maxEsclusioni)
	}
	for _, e := range cfg.Escludi {
		if !reEsclusione.MatchString(strings.TrimSpace(e)) {
			return cfg, fmt.Errorf("esclusione %q non valida", findingkit.Tronca(e, 60))
		}
	}
	if len(cfg.HostPath) > 128 {
		return cfg, fmt.Errorf("host_path troppo lungo")
	}
	for _, v := range []struct {
		nome          string
		val, min, max int
	}{
		{"edr_stale_days", cfg.GiorniEDR, 1, 365},
		{"mdm_stale_days", cfg.GiorniMDM, 1, 365},
		{"expected_inputs", cfg.ExpectedInputs, 0, 2},
		{"max_discovered", cfg.MaxScoperti, 1, maxScopertiMassimo},
		{"max_devices", cfg.MaxDispositivi, 1, maxDispositiviMax},
	} {
		if v.val != 0 && (v.val < v.min || v.val > v.max) {
			return cfg, fmt.Errorf("%s %d fuori scala (%d-%d)", v.nome, v.val, v.min, v.max)
		}
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	return cfg, nil
}

func preparaOpzioni(cfg config) (opzioni, error) {
	o := opzioni{cfg: cfg, fonti: map[string]bool{}, regione: cfg.Regione, giorniEDR: edrDefault, giorniMDM: mdmDefault,
		maxScoperti: maxScopertiDefault, maxDispositivi: maxDispositiviDef, timeout: timeoutDefault}
	for _, f := range cfg.Fonti {
		o.fonti[f] = true
	}
	imposta := func(dst *int, v int) {
		if v > 0 {
			*dst = v
		}
	}
	imposta(&o.giorniEDR, cfg.GiorniEDR)
	imposta(&o.giorniMDM, cfg.GiorniMDM)
	imposta(&o.maxScoperti, cfg.MaxScoperti)
	imposta(&o.maxDispositivi, cfg.MaxDispositivi)
	if cfg.TimeoutMs > 0 {
		o.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	s, err := enrich.Chiave("client_secret_env", cfg.SegretoEnv, true)
	if err != nil {
		return o, err
	}
	o.segreto = s
	return o, nil
}
