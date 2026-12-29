package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

type impostazioni struct {
	config
	base      string
	host      string
	soglia    plugincontract.Severity
	modelli   bool
	tentativi int
	timeout   time.Duration
}

var (
	segmentoRepo  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	prefissoRamo  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,39}$`)
	ramoValido    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	percorsoValid = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+){0,19}$`)
)

func leggiConfig(raw json.RawMessage) (impostazioni, error) {
	var imp impostazioni
	if err := consegna.LeggiConfig(raw, &imp.config); err != nil {
		return imp, err
	}
	c := &imp.config
	switch c.Modo = strings.ToLower(strings.TrimSpace(c.Modo)); c.Modo {
	case "":
		c.Modo = modoDryRun
	case modoDryRun, modoApply:
	default:
		return imp, fmt.Errorf("mode %q non valido (dry_run o apply)", consegna.Tronca(c.Modo, 20))
	}
	switch c.Provider = strings.ToLower(strings.TrimSpace(c.Provider)); c.Provider {
	case provGitHub, provGitLab:
	case "":
		return imp, fmt.Errorf("provider mancante (github o gitlab)")
	default:
		return imp, fmt.Errorf("provider %q non valido (github o gitlab)", consegna.Tronca(c.Provider, 20))
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = baseDefault[c.Provider]
	}
	u, err := consegna.BaseURL("base_url", c.BaseURL, c.PermettiHTTP)
	if err != nil {
		return imp, err
	}
	imp.base, imp.host = u.String(), u.Hostname()
	if err := consegna.HostAmmesso(EnvHostAmmessi, imp.host); err != nil {
		return imp, err
	}
	c.Repo = strings.Trim(strings.TrimSpace(c.Repo), "/")
	if err := validaRepo(c.Provider, c.Repo); err != nil {
		return imp, err
	}
	c.RamoBase = strings.TrimSpace(c.RamoBase)
	if c.RamoBase != "" && !ramoSicuro(c.RamoBase) {
		return imp, fmt.Errorf("base_branch %q non valido", consegna.Tronca(c.RamoBase, 60))
	}
	if n := strings.TrimSpace(c.TokenEnv); n == "" || !consegna.NomeVariabileValido(n) {
		return imp, fmt.Errorf("token_env deve essere il nome della variabile d'ambiente con il token")
	}
	if len(c.Manifest) == 0 {
		c.Manifest = append(consegna.Lista(nil), manifestDefault...)
	}
	if len(c.Manifest) > maxManifest {
		return imp, fmt.Errorf("manifests: al massimo %d percorsi", maxManifest)
	}
	for i, p := range c.Manifest {
		p = strings.TrimPrefix(strings.TrimSpace(p), "./")
		if !percorsoSicuro(p) {
			return imp, fmt.Errorf("manifests: percorso %q non valido (relativo, senza ..)", consegna.Tronca(p, 80))
		}
		if ecosistemaManifest(p) == "" {
			return imp, fmt.Errorf("manifests: %q non e' un manifest supportato (go.mod, package.json, requirements*.txt, pom.xml)", consegna.Tronca(p, 80))
		}
		c.Manifest[i] = p
	}
	imp.modelli = c.ModelliIaC == nil || *c.ModelliIaC
	if len(c.Asset) > 512 || strings.ContainsAny(c.Asset, "\x00\r\n") {
		return imp, fmt.Errorf("asset non valido")
	}
	if imp.soglia, err = consegna.Soglia(c.Soglia, plugincontract.SeverityMedium); err != nil {
		return imp, err
	}
	if c.MaxPR == 0 {
		c.MaxPR = maxPRDefault
	}
	if c.MaxPR < 1 || c.MaxPR > maxPRMassimo {
		return imp, fmt.Errorf("max_prs %d fuori scala (1-%d)", c.MaxPR, maxPRMassimo)
	}
	if c.Prefisso = strings.TrimSpace(c.Prefisso); c.Prefisso == "" {
		c.Prefisso = prefissoDefault
	}
	if !prefissoRamo.MatchString(c.Prefisso) || strings.Contains(c.Prefisso, "..") || strings.Contains(c.Prefisso, "//") {
		return imp, fmt.Errorf("branch_prefix %q non valido (lettere, cifre, . _ / -, al massimo 40 caratteri)", consegna.Tronca(c.Prefisso, 60))
	}
	if len(c.Etichette) > maxEtichette {
		return imp, fmt.Errorf("labels: al massimo %d etichette", maxEtichette)
	}
	for _, l := range c.Etichette {
		if strings.TrimSpace(l) == "" || len(l) > 50 || strings.ContainsAny(l, ",\r\n\x00") {
			return imp, fmt.Errorf("labels: %q non valida (al massimo 50 caratteri, niente virgole)", consegna.Tronca(l, 40))
		}
	}
	r := ritentiDefault
	if c.Ritenti != nil {
		r = *c.Ritenti
	}
	if r < 0 || r > ritentiMassimo {
		return imp, fmt.Errorf("retries %d fuori scala (0-%d)", r, ritentiMassimo)
	}
	imp.tentativi = r + 1
	imp.timeout = timeoutDefault
	if c.TimeoutMs != 0 {
		imp.timeout = time.Duration(c.TimeoutMs) * time.Millisecond
	}
	if imp.timeout <= 0 || imp.timeout > timeoutMassimo {
		return imp, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", c.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	return imp, nil
}

func validaRepo(provider, repo string) error {
	parti := strings.Split(repo, "/")
	min, max := 2, 2
	if provider == provGitLab {
		max = 10
	}
	if len(parti) < min || len(parti) > max {
		if provider == provGitHub {
			return fmt.Errorf("repo deve essere owner/nome")
		}
		return fmt.Errorf("repo deve essere gruppo/progetto (con al massimo 10 livelli)")
	}
	for _, p := range parti {
		if !segmentoRepo.MatchString(p) || p == "." || p == ".." {
			return fmt.Errorf("repo %q non valido (lettere, cifre, '.', '_', '-')", consegna.Tronca(repo, 80))
		}
	}
	return nil
}

// ramoSicuro valida un nome di branch con le regole di git che contano qui:
// niente .., niente // , niente .lock finale ne' barra finale.
func ramoSicuro(r string) bool {
	return ramoValido.MatchString(r) && !strings.Contains(r, "..") && !strings.Contains(r, "//") &&
		!strings.HasSuffix(r, "/") && !strings.HasSuffix(r, ".lock") && !strings.HasSuffix(r, ".")
}

// percorsoSicuro valida un percorso di file nel repository.
func percorsoSicuro(p string) bool {
	if !percorsoValid.MatchString(p) {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." || strings.EqualFold(s, ".git") {
			return false
		}
	}
	return true
}

// repoAmmesso applica la lista di repository dell'operatore. In apply e'
// obbligatoria: il nodo scrive.
func repoAmmesso(imp impostazioni) error {
	lista := strings.TrimSpace(os.Getenv(EnvRepoAmmessi))
	if lista == "" {
		if imp.Modo == modoApply {
			return fmt.Errorf("in apply il repository deve stare nella lista %s dell'operatore (vuota o non autorizzata in PLUGIN_ENV_ALLOW)", EnvRepoAmmessi)
		}
		return nil
	}
	atteso := strings.ToLower(imp.host + "/" + imp.Repo)
	for _, r := range strings.Split(lista, ",") {
		r = strings.ToLower(strings.Trim(strings.TrimSpace(r), "/"))
		if r == atteso || r == strings.ToLower(imp.Repo) {
			return nil
		}
	}
	return fmt.Errorf("repository %s non presente in %s", imp.Repo, EnvRepoAmmessi)
}
