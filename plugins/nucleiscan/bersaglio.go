package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// bersaglio e' il target validato.
type bersaglio struct {
	// perNuclei e' il valore passato a -target: la URL senza credenziali, o
	// host[:porta].
	perNuclei string
	// asset e' l'asset dei finding web-vuln: per una URL l'origine piu' il
	// path, senza barra finale, query, frammento ne' credenziali; per un host
	// il nome in minuscolo o l'IP.
	asset string
	// host e' il nome o l'IP, senza porta ne' parentesi.
	host string
	// porte sono quelle da sondare prima di lanciare nuclei.
	porte []int
}

// Bersaglio valida un target: una URL http/https o host[:porta]. Niente CIDR,
// niente liste: un nodo, un bersaglio. Gli errori non citano mai la URL
// intera, che puo' contenere un token nella query.
func Bersaglio(grezzo string) (bersaglio, error) {
	g := strings.TrimSpace(grezzo)
	if g == "" {
		return bersaglio{}, errors.New("bersaglio vuoto")
	}
	if len(g) > maxLunghezzaURL {
		return bersaglio{}, fmt.Errorf("bersaglio oltre %d caratteri", maxLunghezzaURL)
	}
	// La virgola e' il separatore delle liste di nuclei: "a,b" diventerebbe due
	// bersagli. Spazi e caratteri di controllo non stanno in una URL valida.
	for _, r := range g {
		if r == ',' || r <= ' ' || r == 0x7f {
			return bersaglio{}, errors.New("bersaglio con virgole, spazi o caratteri di controllo")
		}
	}
	if strings.HasPrefix(g, "-") {
		return bersaglio{}, errors.New("bersaglio non valido: non puo' iniziare con '-'")
	}

	if strings.Contains(g, "://") {
		u, err := url.Parse(g)
		if err != nil {
			return bersaglio{}, fmt.Errorf("URL non valida: %s", netguard.Oscura(g))
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return bersaglio{}, fmt.Errorf("schema %q non ammesso: solo http e https", u.Scheme)
		}
		h := u.Hostname()
		if !hostValido(h) {
			return bersaglio{}, fmt.Errorf("URL con host non valido: %s", netguard.Oscura(g))
		}
		porta := 443
		if u.Scheme == "http" {
			porta = 80
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return bersaglio{}, fmt.Errorf("porta %q non valida", p)
			}
			porta = n
		}
		// Le credenziali nella URL nuclei le userebbe come autenticazione: chi
		// scrive il workflow non deve poter far partire una password. Si
		// scartano, come in http-headers.
		u.User = nil
		u.Fragment = ""
		asset := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimSuffix(u.EscapedPath(), "/")
		return bersaglio{perNuclei: u.String(), asset: asset, host: strings.ToLower(h), porte: []int{porta}}, nil
	}

	// host[:porta], con l'IPv6 tra parentesi se c'e' la porta.
	host, porta := g, 0
	if h, p, err := net.SplitHostPort(g); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return bersaglio{}, fmt.Errorf("porta %q non valida", p)
		}
		host, porta = h, n
	}
	host = strings.Trim(host, "[]")
	if !hostValido(host) {
		return bersaglio{}, fmt.Errorf("bersaglio non valido: %q — ammessi URL http/https, hostname e IP", troncaTesto(g, 100))
	}
	b := bersaglio{host: strings.ToLower(host), asset: strings.ToLower(host)}
	if a, err := netip.ParseAddr(host); err == nil {
		b.host, b.asset = a.String(), a.String()
	}
	b.perNuclei = b.host
	if porta > 0 {
		b.perNuclei = net.JoinHostPort(b.host, strconv.Itoa(porta))
		b.porte = []int{porta}
	} else {
		// Senza porta nuclei prova http e https: basta che una delle due
		// risponda perche' il controllo abbia senso.
		b.porte = []int{443, 80}
	}
	return b, nil
}

// hostValido ammette un IP o un hostname di etichette DNS. Niente "_", niente
// CIDR, niente nomi che sembrano opzioni.
func hostValido(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	for _, e := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if !etichettaDNS.MatchString(e) {
			return false
		}
	}
	return true
}

func risolviTarget(cfg config, dati map[string]any) (string, error) {
	if t := strings.TrimSpace(cfg.Target); t != "" {
		return t, nil
	}
	v, ok := xform.SoloValore(dati, "target")
	if !ok {
		return "", fmt.Errorf("bersaglio mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.TargetPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	t := strings.TrimSpace(xform.ToString(v))
	if t == "" {
		return "", fmt.Errorf("bersaglio vuoto nel dato in ingresso")
	}
	return t, nil
}
