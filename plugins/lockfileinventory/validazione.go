package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/lockfilekit"
)

// impostazioni e' la config validata.
type impostazioni struct {
	config
	formato    string
	origine    string
	includiDev bool
	maxFile    int
	maxByte    int
	maxPacch   int
	timeout    time.Duration
}

var controllo = regexp.MustCompile(`[\x00-\x1f\x7f]`)

func leggiConfig(raw json.RawMessage) (impostazioni, error) {
	var imp impostazioni
	if err := findingkit.LeggiConfig(raw, &imp.config); err != nil {
		return imp, err
	}
	c := &imp.config
	switch f := strings.ToLower(strings.TrimSpace(c.Format)); f {
	case "", "auto":
	default:
		if _, ok := lockfilekit.EcosistemaFormato[f]; !ok {
			return imp, fmt.Errorf("format %q non valido", consegna.Tronca(c.Format, 30))
		}
		imp.formato = f
	}
	switch o := strings.ToLower(strings.TrimSpace(c.Origin)); o {
	case "", "auto":
	case origProduzione, origRepo, origMount:
		imp.origine = o
	default:
		return imp, fmt.Errorf("origin %q non valida (auto, production, repo, mount)", consegna.Tronca(c.Origin, 30))
	}
	imp.includiDev = c.IncludeDev == nil || *c.IncludeDev
	var err error
	if imp.maxFile, err = intervallo("max_files", c.MaxFiles, maxFileDefault, maxFileMassimo); err != nil {
		return imp, err
	}
	if imp.maxByte, err = intervallo("max_file_bytes", c.MaxFileBytes, maxByteDefault, maxByteMassimo); err != nil {
		return imp, err
	}
	if imp.maxPacch, err = intervallo("max_packages", c.MaxPackages, maxPacchettiDefault, maxPacchettiMassimo); err != nil {
		return imp, err
	}
	if c.TimeoutMs < 0 || time.Duration(c.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return imp, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", c.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	imp.timeout = timeoutMassimo
	if c.TimeoutMs > 0 {
		imp.timeout = time.Duration(c.TimeoutMs) * time.Millisecond
	}
	if len(c.URLs) > imp.maxFile {
		return imp, fmt.Errorf("urls: %d URL, oltre max_files (%d)", len(c.URLs), imp.maxFile)
	}
	for _, u := range c.URLs {
		if _, err := validaURL(u, c.PermettiHTTP); err != nil {
			return imp, err
		}
	}
	c.MountDir = strings.TrimSpace(c.MountDir)
	if c.MountDir != "" {
		if !filepath.IsAbs(c.MountDir) || filepath.Clean(c.MountDir) != c.MountDir || c.MountDir == "/" {
			return imp, fmt.Errorf("mount_dir deve essere un percorso assoluto e pulito, diverso da /")
		}
	}
	if len(c.Paths) > 0 && c.MountDir == "" {
		return imp, fmt.Errorf("paths richiede mount_dir")
	}
	if len(c.Paths) > imp.maxFile {
		return imp, fmt.Errorf("paths: %d file, oltre max_files (%d)", len(c.Paths), imp.maxFile)
	}
	for _, p := range c.Paths {
		if err := validaRelativo(p); err != nil {
			return imp, err
		}
	}
	if len(c.Testo) > maxTesto {
		return imp, fmt.Errorf("text di %d byte: al massimo %d MiB in configurazione", len(c.Testo), maxTesto>>20)
	}
	c.Filename = strings.TrimSpace(c.Filename)
	if c.Filename != "" && (len(c.Filename) > 255 || controllo.MatchString(c.Filename)) {
		return imp, fmt.Errorf("filename non valido")
	}
	c.Asset = strings.TrimSpace(c.Asset)
	if len(c.Asset) > maxNome || strings.ContainsFunc(c.Asset, unicode.IsControl) {
		return imp, fmt.Errorf("asset non valido (al massimo %d caratteri, niente caratteri di controllo)", maxNome)
	}
	return imp, nil
}

func intervallo(campo string, v, def, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 1 || v > max {
		return 0, fmt.Errorf("%s %d fuori scala (1-%d)", campo, v, max)
	}
	return v, nil
}

// validaURL accetta solo https (http con allow_insecure_http), senza
// credenziali nella URL. L'errore non cita la URL, che puo' contenere un
// token in query.
func validaURL(s string, permettiHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("URL di un lockfile non valida")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !permettiHTTP {
			return nil, fmt.Errorf("URL di un lockfile in http: usa https, o allow_insecure_http per un laboratorio")
		}
	default:
		return nil, fmt.Errorf("URL di un lockfile con schema non ammesso (serve https)")
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL di un lockfile con credenziali: non sono ammesse")
	}
	return u, nil
}

// validaRelativo: un percorso sotto mount_dir, senza uscirne.
func validaRelativo(p string) error {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) || strings.Contains(p, "\x00") || len(p) > 1024 {
		return fmt.Errorf("paths: %q deve essere un percorso relativo a mount_dir", consegna.Tronca(p, 60))
	}
	c := filepath.Clean(p)
	if c == ".." || strings.HasPrefix(c, "../") || strings.Contains(c, "/../") {
		return fmt.Errorf("paths: %q esce da mount_dir", consegna.Tronca(p, 60))
	}
	return nil
}
