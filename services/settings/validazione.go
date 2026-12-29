package settings

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"go-va-continous-scanner/plugins/netguard"
)

// ErrValidazione avvolge gli errori dovuti al body: il controller risponde
// 400 con il messaggio.
var ErrValidazione = errors.New("impostazione non valida")

func invalida(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrValidazione, fmt.Sprintf(format, a...))
}

// Valida verifica e normalizza base URL e modello di un aggiornamento.
// base_url vuoto vuol dire "nessun endpoint dalla console": vale
// l'ambiente, o api.openai.com se dalla console c'è solo la chiave.
func (in *AggiornaLLM) Valida() error {
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	if in.BaseURL != "" {
		u, err := ValidaBaseURL(in.BaseURL, in.AllowHTTP)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrValidazione, err.Error())
		}
		in.BaseURL = u
	}
	in.Model = strings.TrimSpace(in.Model)
	if err := ValidaModello(in.Model); err != nil {
		return fmt.Errorf("%w: %s", ErrValidazione, err.Error())
	}
	if in.APIKey != nil {
		k := strings.TrimSpace(*in.APIKey)
		if len(k) > maxAPIKey {
			return invalida("api_key troppo lunga")
		}
		for _, r := range k {
			if r < 0x21 || r > 0x7e {
				return invalida("api_key contiene spazi o caratteri non stampabili")
			}
		}
		in.APIKey = &k
	}
	return nil
}

// ValidaBaseURL verifica l'endpoint e lo normalizza (senza "/" finale):
//   - https, oppure http solo con allowHTTP e verso loopback o reti private
//     (un IP privato nella URL; per un nome lo verifica il client alla
//     connessione, sull'indirizzo risolto);
//   - niente credenziali, query o frammento;
//   - niente link-local né endpoint di metadata cloud (netguard).
func ValidaBaseURL(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("base_url è vuoto")
	}
	if len(raw) > maxBaseURL {
		return "", errors.New("base_url troppo lungo")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || r > unicode.MaxASCII {
			return "", errors.New("base_url contiene spazi o caratteri non ASCII")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("base_url non è una URL valida")
	}
	if u.User != nil {
		return "", errors.New("base_url non può contenere credenziali (utente:password@): la chiave va nel campo api_key")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "?") {
		return "", errors.New("base_url non può contenere una query")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("base_url non può contenere un frammento (#)")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("base_url deve essere una URL assoluta, es. https://api.openai.com/v1")
	}
	host := strings.ToLower(u.Hostname())
	ip, isIP := parseIP(host)
	if isIP {
		if err := netguard.Verifica(ip); err != nil {
			return "", fmt.Errorf("base_url: %v", err)
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return "", errors.New("base_url: indirizzo non valido come destinazione")
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return "", errors.New("base_url in http: è ammesso solo con allow_http, per un endpoint locale (Ollama, vLLM, LM Studio) su loopback o rete privata; altrimenti usa https")
		}
		if isIP && !Privato(ip) {
			return "", errors.New("base_url in http: è ammesso solo verso loopback o reti private")
		}
	default:
		return "", errors.New("base_url deve essere https:// (o http:// verso un endpoint locale, con allow_http)")
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return "", errors.New("base_url: porta non valida")
		}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/"), nil
}

func parseIP(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

// cgnat è 100.64.0.0/10: reti private di operatori e VPN come Tailscale.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Privato dice se ip è loopback o di una rete privata (RFC 1918, ULA,
// CGNAT): le sole destinazioni ammesse in http.
func Privato(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.IsLoopback() || ip.IsPrivate() || cgnat.Contains(ip)
}

// ValidaModello verifica il nome del modello: corto, senza spazi né
// caratteri di controllo. Vuoto è ammesso (vale il default).
func ValidaModello(m string) error {
	if len(m) > maxModello {
		return fmt.Errorf("model troppo lungo (al massimo %d caratteri)", maxModello)
	}
	for _, r := range m {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("model non può contenere spazi o caratteri di controllo")
		}
	}
	return nil
}
