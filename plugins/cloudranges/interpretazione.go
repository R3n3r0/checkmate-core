package cloudranges

import (
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"net/netip"
	"strings"
)

// ---------------------------------------------------------------------------
// Interpretazione

// Interpreta decodifica il corpo della fonte di un provider (per Cloudflare
// le due liste v4 e v6 concatenate) e ritorna gli intervalli validi e la
// versione dell'elenco. Prefissi non validi o troppo larghi sono scartati;
// un elenco senza prefissi validi e' un errore.
func Interpreta(p string, corpo []byte) ([]Intervallo, string, error) {
	var (
		iv       []Intervallo
		versione string
		err      error
	)
	switch p {
	case AWS:
		iv, versione, err = interpretaAWS(corpo)
	case GCP:
		iv, versione, err = interpretaGCP(corpo)
	case Azure:
		iv, versione, err = interpretaAzure(corpo)
	case Cloudflare:
		iv, err = interpretaTesto(Cloudflare, corpo)
	case Fastly:
		iv, err = interpretaFastly(corpo)
	case Oracle:
		iv, versione, err = interpretaOracle(corpo)
	default:
		return nil, "", fmt.Errorf("provider %q sconosciuto", p)
	}
	if err != nil {
		return nil, "", err
	}
	if len(iv) == 0 {
		return nil, "", fmt.Errorf("elenco %s senza prefissi validi", p)
	}
	return iv, enrich.Tronca(versione, 60), nil
}

// aggiungi valida un prefisso e lo accoda: un prefisso non valido o troppo
// largo e' scartato in silenzio, oltre il tetto e' un errore.
func aggiungi(iv *[]Intervallo, p, prefisso, servizio, regione string) error {
	pr, err := netip.ParsePrefix(strings.TrimSpace(prefisso))
	if err != nil {
		return nil
	}
	pr = pr.Masked()
	if pr.Addr().Is4() && pr.Bits() < minBitsIPv4 || !pr.Addr().Is4() && pr.Bits() < minBitsIPv6 {
		return nil
	}
	if len(*iv) >= maxIntervalli {
		return fmt.Errorf("elenco %s con oltre %d prefissi", p, maxIntervalli)
	}
	*iv = append(*iv, Intervallo{Prefisso: pr, Provider: p, Servizio: campo(servizio), Regione: campo(regione)})
	return nil
}

// campo pulisce servizio e regione: arrivano da una fonte esterna e finiscono
// in evidence e nelle tabelle.
func campo(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxCampo || !campoOK.MatchString(s) {
		return ""
	}
	return s
}
