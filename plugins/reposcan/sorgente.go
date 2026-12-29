package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
	legami "go-va-continous-scanner/plugins/segreti"
	"go-va-continous-scanner/plugins/xform"
)

// --- sorgente ---

// Repo e' una URL di repository validata.
type Repo struct {
	URL  *url.URL
	Host string // hostname senza porta, minuscolo
}

// Asset e' la URL senza .git e barra finale, come in iac-scan: lo stesso
// repository analizzato dai due plugin ha lo stesso asset.
func (r Repo) Asset() string {
	p := strings.TrimSuffix(strings.TrimSuffix(r.URL.Path, "/"), ".git")
	return r.URL.Scheme + "://" + strings.ToLower(r.URL.Host) + p
}

// LeggiRepo valida la URL di un repository: solo https, nessuna
// credenziale (il token arriva da token_env), nessuna query o frammento, un
// percorso fatto di segmenti semplici.
func LeggiRepo(s string) (Repo, error) {
	var r Repo
	if s == "" || len(s) > 512 {
		return r, fmt.Errorf("URL del repository vuota o troppo lunga")
	}
	u, err := url.Parse(s)
	if err != nil {
		return r, fmt.Errorf("URL del repository non valida")
	}
	if u.Scheme != "https" {
		return r, fmt.Errorf("URL del repository non ammessa: solo https://")
	}
	if u.User != nil {
		return r, fmt.Errorf("la URL del repository non deve contenere credenziali: usa token_env")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.Contains(s, "#") {
		return r, fmt.Errorf("la URL del repository non deve avere query o frammento")
	}
	if !hostValido.MatchString(u.Host) {
		return r, fmt.Errorf("host del repository %q non valido", findingkit.Tronca(u.Host, 80))
	}
	if !percorsoRepo.MatchString(u.Path) || strings.Contains(u.Path, "..") {
		return r, fmt.Errorf("percorso del repository %q non valido", findingkit.Tronca(u.Path, 80))
	}
	r.URL = u
	r.Host = strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	return r, nil
}

// risolviRepo legge il repository dalla config o dal nodo a monte, e
// controlla che il token vada solo al suo host.
func risolviRepo(imp impostazioni, dati map[string]any) (Repo, error) {
	grezzo, daConfig := imp.RepoURL, true
	if grezzo == "" {
		daConfig = false
		v, ok := xform.SoloValore(dati, "source")
		if !ok {
			return Repo{}, fmt.Errorf("repository mancante: indica repo_url o collega un nodo a monte")
		}
		if p := strings.TrimSpace(imp.SorgentePath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return Repo{}, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		} else if m, ok := v.(map[string]any); ok {
			if m["repo_url"] == nil {
				return Repo{}, fmt.Errorf("l'oggetto in ingresso non ha repo_url: indica source_path")
			}
			v = m["repo_url"]
		}
		s, ok := v.(string)
		if !ok {
			return Repo{}, fmt.Errorf("il repository in ingresso non e' una stringa")
		}
		grezzo = strings.TrimSpace(s)
	}
	r, err := LeggiRepo(grezzo)
	if err != nil {
		return r, err
	}
	if imp.TokenEnv != "" {
		atteso := imp.HostToken
		if atteso == "" && daConfig {
			atteso = strings.ToLower(r.URL.Host)
		}
		if strings.ToLower(r.URL.Host) != atteso && r.Host != atteso {
			return r, fmt.Errorf("il repository %s non sta sull'host del token (%s): non analizzato, il token non si invia altrove", r.Asset(), atteso)
		}
	}
	return r, nil
}

// token legge il segreto del repository, che deve essere legato al suo host
// in PLUGIN_SECRET_HOSTS. Gli errori citano il nome della variabile, mai il
// valore.
func token(imp impostazioni, host string) (utente, valore string, err error) {
	if imp.TokenEnv == "" {
		return "", "", nil
	}
	if err := legami.Legato(imp.TokenEnv, host); err != nil {
		return "", "", fmt.Errorf("token_env: %w", err)
	}
	v := strings.TrimSpace(os.Getenv(imp.TokenEnv))
	if v == "" {
		return "", "", fmt.Errorf("la variabile d'ambiente %q indicata in token_env e' vuota o non impostata (va elencata anche in PLUGIN_ENV_ALLOW)", imp.TokenEnv)
	}
	if strings.ContainsAny(v, "\r\n\x00 ") || len(v) > 4096 {
		return "", "", fmt.Errorf("la variabile d'ambiente %q indicata in token_env non contiene un token valido", imp.TokenEnv)
	}
	switch imp.TipoToken {
	case "github":
		utente = "x-access-token"
	case "gitlab":
		utente = "oauth2"
	default:
		utente = imp.UtenteBase
	}
	return utente, v, nil
}
