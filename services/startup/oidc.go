package startup

import (
	"fmt"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/auth"
)

// checkOIDCDeployment controlla che l'SSO sia coerente con il resto della
// configurazione: il callback deve arrivare con un Host accettato da Guard, e
// i cookie senza Secure (OIDC_REDIRECT_URL in http) sono ammessi solo con il
// server in ascolto su loopback.
func checkOIDCDeployment(cfg *auth.Config, bindHost string, allowedHosts []string) error {
	if !cfg.SecureCookies() && !middleware.IsLoopback(bindHost) {
		return fmt.Errorf("OIDC_REDIRECT_URL in http:// è ammesso solo con BIND_ADDR su loopback")
	}
	host := cfg.RedirectHost()
	for _, h := range allowedHosts {
		if h == "*" || h == host {
			return nil
		}
	}
	return fmt.Errorf("l'host di OIDC_REDIRECT_URL (%s) non è in ALLOWED_HOSTS", host)
}
