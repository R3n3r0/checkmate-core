package consegna

import (
	"fmt"
	neturl "net/url"
	"os"
	"strings"
)

// --- URL ----------------------------------------------------------------------

// BaseURL valida la URL di base di un servizio. Serve https, a meno che
// permettiHTTP (un flag esplicito, per i laboratori) non ammetta http: un
// token mandato in chiaro e' un token regalato. Niente credenziali nella URL
// (vanno nelle variabili d'ambiente), niente query ne' frammento. La barra
// finale si toglie. L'errore non cita la URL, che potrebbe contenere segreti.
func BaseURL(campo, raw string, permettiHTTP bool) (*neturl.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%s mancante", campo)
	}
	u, err := neturl.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("%s non e' una URL valida", campo)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !permettiHTTP {
			return nil, fmt.Errorf("%s usa http: il token viaggerebbe in chiaro. Usa https, oppure allow_insecure_http per un laboratorio", campo)
		}
	default:
		return nil, fmt.Errorf("%s deve usare https", campo)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s non deve contenere credenziali: usa le variabili d'ambiente", campo)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, fmt.Errorf("%s non deve avere query ne' frammento", campo)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%s senza host", campo)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// HostAmmesso applica la lista di host consentiti decisa dall'operatore
// nella variabile envNome (separati da virgola; vuota = nessun limite).
// Chi puo' modificare un workflow sceglie la URL di base: senza la lista,
// potrebbe mandare il token a un server suo.
func HostAmmesso(envNome, host string) error {
	lista := strings.TrimSpace(os.Getenv(envNome))
	if lista == "" {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range strings.Split(lista, ",") {
		if strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")) == host && host != "" {
			return nil
		}
	}
	return fmt.Errorf("host %q non presente in %s", host, envNome)
}
