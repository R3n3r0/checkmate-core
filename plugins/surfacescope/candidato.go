package main

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Tipi di candidato.
const (
	tipoNome = "name"
	tipoIP   = "ip"
	tipoURL  = "url"
)

// candidato e' un nome, un IP o una URL normalizzati.
type candidato struct {
	Tipo string
	// Valore e' la forma canonica: nome minuscolo in punycode, IP canonico,
	// URL schema://host[:porta]/percorso senza credenziali, query e frammento.
	Valore string
	// Host e' il nome o l'IP (per una URL, il suo host).
	Host string
	IP   netip.Addr
}

// classifica interpreta un valore grezzo. ok=false se non e' un nome, un IP
// o una URL http/https; rete=true se e' un prefisso CIDR (non si espande).
func classifica(s string) (c candidato, rete bool, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxLungValore {
		return c, false, false
	}
	if strings.Contains(s, "://") {
		return classificaURL(s)
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return c, true, false
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return candidatoIP(ip), false, true
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return c, false, false
		}
		s = h
		if ip, err := netip.ParseAddr(s); err == nil {
			return candidatoIP(ip), false, true
		}
	}
	nome, ok := NormalizzaNome(s)
	if !ok {
		return c, false, false
	}
	return candidato{Tipo: tipoNome, Valore: nome, Host: nome}, false, true
}

func candidatoIP(ip netip.Addr) candidato {
	ip = ip.Unmap().WithZone("")
	return candidato{Tipo: tipoIP, Valore: ip.String(), Host: ip.String(), IP: ip}
}

// classificaURL accetta solo http e https. Credenziali, query e frammento si
// tolgono: possono contenere token, e non cambiano l'asset.
func classificaURL(s string) (candidato, bool, bool) {
	var c candidato
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return c, false, false
	}
	schema := strings.ToLower(u.Scheme)
	if schema != "http" && schema != "https" {
		return c, false, false
	}
	h := u.Hostname()
	var host string
	var ip netip.Addr
	if a, err := netip.ParseAddr(h); err == nil {
		ip = a.Unmap().WithZone("")
		host = ip.String()
	} else {
		n, ok := NormalizzaNome(h)
		if !ok {
			return c, false, false
		}
		host = n
	}
	hostPorta := host
	if ip.Is6() {
		hostPorta = "[" + host + "]"
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return c, false, false
		}
		if !(schema == "http" && n == 80) && !(schema == "https" && n == 443) {
			hostPorta = net.JoinHostPort(host, p)
		}
	}
	percorso := u.EscapedPath()
	if percorso == "/" {
		percorso = ""
	}
	return candidato{Tipo: tipoURL, Valore: schema + "://" + hostPorta + percorso, Host: host, IP: ip}, false, true
}

// NormalizzaNome porta un hostname in minuscolo, senza punto finale e senza
// il "*." iniziale dei certificati wildcard, con gli IDN in punycode. Servono
// almeno due etichette; un IP non e' un nome.
func NormalizzaNome(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	s = strings.TrimPrefix(s, "*.")
	if s == "" || len(s) > 253*4 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		// I nomi con underscore (_dmarc, _sip) non passano dal profilo
		// Lookup: si accettano se sono gia' ASCII.
		a = s
	}
	a = strings.ToLower(a)
	if len(a) > 253 {
		return "", false
	}
	parti := strings.Split(a, ".")
	if len(parti) < 2 {
		return "", false
	}
	for _, p := range parti {
		if !etichetta(p) {
			return "", false
		}
	}
	// Un TLD tutto numerico non esiste: e' un IP scritto male.
	if _, err := strconv.Atoi(parti[len(parti)-1]); err == nil {
		return "", false
	}
	return a, true
}

// etichetta: lettere, cifre, trattini interni e underscore, al massimo 63.
func etichetta(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// suffisso dice se nome e' dominio o un suo sottodominio, al confine di
// etichetta: example.com contiene www.example.com, non badexample.com.
func suffisso(nome, dominio string) bool {
	return nome == dominio || strings.HasSuffix(nome, "."+dominio)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
