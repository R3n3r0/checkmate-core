package httpcore

import (
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"golang.org/x/net/publicsuffix"
)

// chiaveHops e' la chiave di contesto sotto cui unaVolta passa il puntatore su
// cui controllaRedirect accumula i redirect effettivamente seguiti.
type chiaveHops struct{}

// controllaRedirect e' la CheckRedirect del client. Decide se seguire secondo
// il RedirectMode; se si', registra l'hop; altrimenti ferma la catena con
// ErrUseLastResponse (la risposta resta leggibile).
func (c *Client) controllaRedirect(req *http.Request, via []*http.Request) error {
	segui, err := c.decidiRedirect(req, via)
	if err != nil {
		return err
	}
	if !segui {
		return http.ErrUseLastResponse
	}
	if h, ok := req.Context().Value(chiaveHops{}).(*[]*url.URL); ok {
		*h = append(*h, req.URL)
	}
	return nil
}

// decidiRedirect applica il RedirectMode. origine e' la prima richiesta della
// catena (via[0]).
func (c *Client) decidiRedirect(req *http.Request, via []*http.Request) (bool, error) {
	if c.opt.Redirect == RedirectNessuno || len(via) == 0 {
		return false, nil
	}
	if len(via) > c.opt.MaxRedirect {
		return false, nil
	}
	origine := via[0].URL
	switch c.opt.Redirect {
	case RedirectStessaOrigine:
		return req.URL.Scheme == origine.Scheme && strings.EqualFold(req.URL.Host, origine.Host), nil
	case RedirectStessoHost:
		return strings.EqualFold(req.URL.Hostname(), origine.Hostname()), nil
	case RedirectStessoSito:
		return stessoSito(req.URL.Hostname(), origine.Hostname(), c.opt.CDNAllowlist), nil
	case RedirectSegui:
		// netguard.LimitaRedirect applica il limite globale e il controllo di
		// ambito; un host fuori ambito viene rifiutato con errore.
		if err := netguard.LimitaRedirect(req, via); err != nil {
			return false, err
		}
		return true, nil
	case RedirectScopo:
		return c.opt.InAmbito != nil && c.opt.InAmbito(req.URL), nil
	default:
		return false, nil
	}
}

// stessoSito e' vero se host e origine condividono l'eTLD+1, oppure se host e'
// (o e' sotto) un dominio della CDNAllowlist.
func stessoSito(host, origine string, cdn []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	origine = strings.ToLower(strings.TrimSuffix(origine, "."))
	if host == origine {
		return true
	}
	for _, c := range cdn {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if host == c || strings.HasSuffix(host, "."+c) {
			return true
		}
	}
	a, err1 := publicsuffix.EffectiveTLDPlusOne(host)
	b, err2 := publicsuffix.EffectiveTLDPlusOne(origine)
	if err1 != nil || err2 != nil {
		return false
	}
	return a == b
}
