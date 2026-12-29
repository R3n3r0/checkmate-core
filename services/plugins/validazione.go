package plugins

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// validate verifica i parametri prima di toccare la rete o il disco.
func (o RepoInstallOptions) validate(allowLocal bool) error {
	if strings.TrimSpace(o.RepoURL) == "" {
		return fmt.Errorf("repo_url è obbligatorio")
	}
	if err := validateRepoURL(o.RepoURL, allowLocal); err != nil {
		return err
	}
	if (o.Tag == "") == (o.Branch == "") {
		return fmt.Errorf("indica esattamente uno fra tag e branch")
	}
	if o.SubPath != "" {
		if filepath.IsAbs(o.SubPath) {
			return fmt.Errorf("sub_path deve essere relativo al repository")
		}
		// Impedisce di uscire dal clone e compilare qualcosa altrove sul server.
		clean := filepath.Clean(o.SubPath)
		if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("sub_path esce dal repository")
		}
	}
	return nil
}

// validateRepoURL ammette solo https://host/..., senza credenziali.
//
// Gli altri trasporti sono esclusi perché allargano la superficie senza
// servire a un repository pubblico: ssh:// e git@host:path usano le chiavi
// dell'utente dello scanner, http:// è in chiaro (il sorgente compilato
// potrebbe essere alterato in transito), file:// e i percorsi locali fanno
// clonare repository del server. Questi ultimi restano possibili solo con
// WithAllowLocalRepos.
//
// Le credenziali nell'URL (https://token@host/...) sono rifiutate: finirebbero
// nei log, negli errori e nella risposta al client.
func validateRepoURL(raw string, allowLocal bool) error {
	if allowLocal {
		if filepath.IsAbs(raw) {
			return nil
		}
		if u, err := url.Parse(raw); err == nil && u.Scheme == "file" && u.User == nil {
			return nil
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("repo_url non valido: indica un URL https://")
	}
	if u.User != nil {
		return fmt.Errorf("repo_url non deve contenere credenziali: sono ammessi solo repository pubblici via https://")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("schema %q non ammesso per repo_url: usa https://", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("repo_url senza host")
	}
	return nil
}

// redactURL toglie l'eventuale userinfo da un URL prima di loggarlo o
// restituirlo: validateRepoURL già la rifiuta, ma è il punto in cui una
// regressione farebbe trapelare un token.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		// Non interpretabile: non sappiamo dove stiano le credenziali, meglio
		// non riportarlo affatto.
		if strings.Contains(raw, "@") {
			return "<url non valido>"
		}
		return raw
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	return u.String()
}
