package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// vecchioCorrisponde è segreti.Corrisponde com'era prima di services/policy.
func vecchioCorrisponde(modello, host string) bool {
	m := strings.ToLower(strings.TrimSuffix(modello, "."))
	switch {
	case m == "" || host == "":
		return false
	case m == "*":
		return true
	case strings.HasPrefix(m, "*."):
		return strings.HasSuffix(host, m[1:]) && len(host) > len(m)-1
	case strings.Contains(m, "/"):
		rete, err := netip.ParsePrefix(m)
		if err != nil {
			return false
		}
		ip, err := netip.ParseAddr(host)
		return err == nil && rete.Contains(ip.Unmap())
	}
	return NormalizzaHost(m) == host
}

// vecchiaVoce è una voce di services/agent.ParsePerimetro com'era prima, con
// Ammette ristretta alla voce: tipo è "nome", "wildcard", "indirizzo" o
// "rete".
type vecchiaVoce struct {
	tipo, norm string
	addr       netip.Addr
	rete       netip.Prefix
}

func vecchiaParseVoce(raw string) (vecchiaVoce, error) {
	v := strings.TrimSpace(raw)
	switch {
	case strings.Contains(v, "/"):
		pref, err := netip.ParsePrefix(v)
		if err != nil {
			return vecchiaVoce{}, fmt.Errorf("targets: %q non è una rete valida (es. 203.0.113.0/24)", v)
		}
		pref = pref.Masked()
		if pref.Addr().Is4() && pref.Bits() < 16 || pref.Addr().Is6() && pref.Bits() < 112 {
			return vecchiaVoce{}, fmt.Errorf("targets: la rete %s è troppo ampia (al massimo /%d in IPv4, /%d in IPv6)", pref, 16, 112)
		}
		if ReteVietata(pref) {
			return vecchiaVoce{}, fmt.Errorf("targets: la rete %s contiene indirizzi link-local, multicast o non specificati", pref)
		}
		return vecchiaVoce{tipo: "rete", rete: pref, norm: pref.String()}, nil
	default:
		if a, err := netip.ParseAddr(strings.Trim(v, "[]")); err == nil {
			a = a.Unmap()
			if IndirizzoVietato(a) {
				return vecchiaVoce{}, fmt.Errorf("targets: l'indirizzo %s è link-local, multicast o non specificato", a)
			}
			return vecchiaVoce{tipo: "indirizzo", addr: a, norm: a.String()}, nil
		}
		nome := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".")
		if after, ok := strings.CutPrefix(nome, "*."); ok {
			if !nomeDNS.MatchString(after) || !strings.Contains(after, ".") && after != "localhost" {
				return vecchiaVoce{}, fmt.Errorf("targets: %q non è un dominio valido", v)
			}
			return vecchiaVoce{tipo: "wildcard", norm: "*." + after}, nil
		}
		if len(nome) > 253 || !nomeDNS.MatchString(nome) {
			return vecchiaVoce{}, fmt.Errorf("targets: %q non è un host, un dominio, un IP o una rete validi", v)
		}
		return vecchiaVoce{tipo: "nome", norm: nome}, nil
	}
}

// ammetteHost è il ramo di Perimetro.Ammette per un host (non una rete).
func (p vecchiaVoce) ammetteHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if IndirizzoVietato(a) {
			return false
		}
		return p.tipo == "indirizzo" && p.addr == a || p.tipo == "rete" && p.rete.Contains(a)
	}
	w := strings.TrimPrefix(p.norm, "*")
	return p.tipo == "nome" && p.norm == host || p.tipo == "wildcard" && strings.HasSuffix(host, w) && len(host) > len(w)
}

// ammetteRete è il ramo di Perimetro.Ammette per una rete.
func (p vecchiaVoce) ammetteRete(r netip.Prefix) bool {
	return p.tipo == "rete" && p.rete.Bits() <= r.Bits() && p.rete.Contains(r.Addr()) ||
		r.IsSingleIP() && p.tipo == "indirizzo" && p.addr == r.Addr().Unmap()
}

// modelliDiProva sono i modelli dei test di plugins/segreti e di
// services/agent, con qualche caso al bordo.
var modelliDiProva = []string{
	// plugins/segreti
	"registry.example.com", "*.corp.example.com", "10.0.0.0/8", "Jira.Example.com.", "*",
	// services/agent: TestPerimetro
	"example.com", "*.svc.example.com", "203.0.113.10", "198.51.100.0/24", "2001:db8::/120",
	"0.0.0.0/0", "169.254.169.254", "169.254.0.0/16", "fe80::1", "*.com", "exa mple.com", "http://x",
	// al bordo
	"", ".", " ", "*.", "*.localhost", "localhost", " example.com ", "EXAMPLE.COM", "[2001:db8::5]", "2001:DB8::5",
	"::ffff:203.0.113.10", "::ffff:10.0.0.0/104", "10.0.0.1/8", "10.0.0.0/16", "203.0.113.0/33", "10.0.0.0/x",
	"https://registry.example.com", "registry.example.com:5000", "[::1]:443", "::1", "224.0.0.1", "ff02::1",
	"0.0.0.0", "::", "2001:db8:0::5", "a_b.internal", "-bad.example.com", strings.Repeat("a.", 127) + "a",
	"*.*.example.com", "*example.com", "10.0.0.0/8 ", "nome%zona", "fe80::1%eth0",
}

// hostDiProva sono host già normalizzati (come li passano LegatoIn ed
// estraiDestinazione).
var hostDiProva = []string{
	"registry.example.com", "evil.example.com", "registry.example.com.evil.net", "web1.corp.example.com",
	"corp.example.com", "xcorp.example.com", "10.1.2.3", "::ffff:10.1.2.3", "192.168.1.1", "dc1.corp.example.com",
	"jira.example.com", "dovunque.example", "", "example.com", "www.example.com", "example.org", "api.svc.example.com",
	"svc.example.com", "203.0.113.10", "203.0.113.11", "::ffff:203.0.113.10", "198.51.100.7", "2001:db8::5",
	"2001:db8::ff", "2001:db8::1:0", "169.254.169.254", "10.0.0.1", "localhost", "a.localhost", "::1", "a_b.internal",
	"224.0.0.1", "0.0.0.0", "x.com", "com", ".", "a.", "2001:db8:0::5", "EXAMPLE.COM",
}
