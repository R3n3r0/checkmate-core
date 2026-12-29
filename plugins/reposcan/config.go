package main

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// --- configurazione ---

var (
	nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	hostValido    = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)
	percorsoRepo  = regexp.MustCompile(`^(?:/[A-Za-z0-9._~-]+){1,10}/?$`)
	refValido     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	utenteValido  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,100}$`)
)

func leggiConfig(raw json.RawMessage) (impostazioni, error) {
	var imp impostazioni
	if err := findingkit.LeggiConfig(raw, &imp.config); err != nil {
		return imp, err
	}
	c := &imp.config
	c.RepoURL = strings.TrimSpace(c.RepoURL)
	if c.RepoURL != "" {
		if _, err := LeggiRepo(c.RepoURL); err != nil {
			return imp, err
		}
	}
	if c.Branch != "" && c.Tag != "" {
		return imp, fmt.Errorf("branch e tag si escludono")
	}
	for campo, v := range map[string]string{"branch": c.Branch, "tag": c.Tag} {
		if v != "" && (!refValido.MatchString(v) || strings.Contains(v, "..") || strings.HasSuffix(v, "/") || strings.HasSuffix(v, ".lock")) {
			return imp, fmt.Errorf("%s %q non valido", campo, findingkit.Tronca(v, 60))
		}
	}
	if c.Storia == 0 {
		c.Storia = storiaDefault
	}
	if c.Storia < 1 || c.Storia > storiaMassima {
		return imp, fmt.Errorf("history_depth %d fuori scala (1-%d)", c.Storia, storiaMassima)
	}
	imp.segreti = c.Segreti == nil || *c.Segreti
	imp.pacchetti = c.Pacchetti == nil || *c.Pacchetti
	imp.regoleIncluse = c.RegoleIncluse == nil || *c.RegoleIncluse
	if !imp.segreti && !c.SAST && !imp.pacchetti {
		return imp, fmt.Errorf("nessun controllo attivo: abilita secrets, sast o packages")
	}
	c.DirRegole = strings.TrimSpace(c.DirRegole)
	if c.DirRegole != "" {
		if !c.SAST {
			return imp, fmt.Errorf("sast_rules_dir vale solo con sast")
		}
		if !filepath.IsAbs(c.DirRegole) || filepath.Clean(c.DirRegole) != c.DirRegole || len(c.DirRegole) > 256 || strings.ContainsAny(c.DirRegole, "\x00\r\n,") {
			return imp, fmt.Errorf("sast_rules_dir deve essere un percorso assoluto e pulito nel rootfs del plugin")
		}
	}
	if c.SAST && !imp.regoleIncluse && c.DirRegole == "" {
		return imp, fmt.Errorf("sast senza regole: lascia builtin_rules o indica sast_rules_dir")
	}
	if len(c.Esclusioni) > maxEsclusioni {
		return imp, fmt.Errorf("exclude_paths: al massimo %d glob", maxEsclusioni)
	}
	for _, g := range c.Esclusioni {
		if strings.TrimSpace(g) == "" || len(g) > 200 || strings.ContainsAny(g, "\x00\r\n") {
			return imp, fmt.Errorf("exclude_paths: glob %q non valido", findingkit.Tronca(g, 40))
		}
	}
	c.MinGravita = strings.ToLower(strings.TrimSpace(c.MinGravita))
	imp.soglia = -1
	if c.MinGravita != "" {
		s := plugincontract.Severity(c.MinGravita)
		if !s.Valid() || s == plugincontract.SeverityInfo {
			return imp, fmt.Errorf("min_severity %q non valida (low, medium, high, critical)", c.MinGravita)
		}
		imp.soglia = s.Rank()
	}
	if c.TokenEnv != "" && !nomeVariabile.MatchString(c.TokenEnv) {
		return imp, fmt.Errorf("token_env deve essere il nome di una variabile d'ambiente, non il suo valore")
	}
	switch c.TipoToken {
	case "", "github", "gitlab", "basic":
	default:
		return imp, fmt.Errorf("token_kind %q non valido (github, gitlab, basic)", findingkit.Tronca(c.TipoToken, 20))
	}
	if (c.TokenEnv == "") != (c.TipoToken == "") {
		return imp, fmt.Errorf("token_env e token_kind vanno indicati insieme")
	}
	if (c.TipoToken == "basic") != (c.UtenteBase != "") {
		return imp, fmt.Errorf("token_user va indicato solo, e sempre, con token_kind basic")
	}
	if c.UtenteBase != "" && !utenteValido.MatchString(c.UtenteBase) {
		return imp, fmt.Errorf("token_user non valido")
	}
	c.HostToken = strings.ToLower(strings.TrimSpace(c.HostToken))
	if c.HostToken != "" {
		if c.TokenEnv == "" {
			return imp, fmt.Errorf("token_host vale solo con token_env")
		}
		if !hostValido.MatchString(c.HostToken) {
			return imp, fmt.Errorf("token_host %q non valido: atteso host[:porta]", findingkit.Tronca(c.HostToken, 80))
		}
	}
	if c.TokenEnv != "" && c.HostToken == "" && c.RepoURL == "" {
		return imp, fmt.Errorf("con il token e la sorgente dal nodo a monte indica token_host: il token va solo a quell'host")
	}
	var err error
	if c.MaxScaricoMB, err = intervallo("max_download_mb", c.MaxScaricoMB, scaricoDefault, scaricoMassimo); err != nil {
		return imp, err
	}
	if c.MaxFile, err = intervallo("max_files", c.MaxFile, fileDefault, fileMassimo); err != nil {
		return imp, err
	}
	if c.MaxFileKB, err = intervallo("max_file_kb", c.MaxFileKB, dimFileDefault, dimFileMassima); err != nil {
		return imp, err
	}
	if c.MaxFinding, err = intervallo("max_findings", c.MaxFinding, findingDefault, findingMassimo); err != nil {
		return imp, err
	}
	if c.MaxPacchetti, err = intervallo("max_packages", c.MaxPacchetti, pacchDefault, pacchMassimo); err != nil {
		return imp, err
	}
	if c.TimeoutMs < 0 || time.Duration(c.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return imp, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", c.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	imp.timeout = timeoutDefault
	if c.TimeoutMs > 0 {
		imp.timeout = time.Duration(c.TimeoutMs) * time.Millisecond
	}
	c.Asset = strings.TrimSpace(c.Asset)
	if len(c.Asset) > 512 || strings.ContainsAny(c.Asset, "\x00\r\n") {
		return imp, fmt.Errorf("asset non valido")
	}
	return imp, nil
}

func intervallo(campo string, v, def, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 1 || v > max {
		return v, fmt.Errorf("%s %d fuori scala (1-%d)", campo, v, max)
	}
	return v, nil
}
