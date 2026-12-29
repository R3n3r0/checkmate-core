package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// bersaglio e' la URL di partenza validata.
type bersaglio struct {
	// url e' la URL di partenza senza credenziali, query ne' frammento.
	url string
	// origine e' schema://host[:porta] in minuscolo, senza la porta di default:
	// l'asset dei finding.
	origine string
	schema  string
	host    string
	porta   int
}

// Bersaglio valida la URL di partenza: solo http e https (un nome senza
// schema vale https), un host DNS o un IP, niente credenziali (si scartano), query e frammento tolti (possono
// contenere un token, e lo spider li ritrova comunque dalle pagine).
func Bersaglio(grezzo string) (bersaglio, error) {
	g := strings.TrimSpace(grezzo)
	if g == "" {
		return bersaglio{}, errors.New("URL di partenza vuota")
	}
	if len(g) > maxLunghezzaURL {
		return bersaglio{}, fmt.Errorf("URL oltre %d caratteri", maxLunghezzaURL)
	}
	for _, r := range g {
		if r <= ' ' || r == 0x7f {
			return bersaglio{}, errors.New("URL con spazi o caratteri di controllo")
		}
	}
	// Un nome senza schema (l'uscita di subdomain-enum) diventa https://nome/.
	if !strings.Contains(g, "://") {
		g = "https://" + g
	}
	u, err := url.Parse(g)
	if err != nil || u.Host == "" {
		return bersaglio{}, fmt.Errorf("URL non valida: %s (attesa http:// o https://)", netguard.Oscura(g))
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return bersaglio{}, fmt.Errorf("schema %q non ammesso: solo http e https", findingkit.Tronca(u.Scheme, 20))
	}
	h := strings.ToLower(u.Hostname())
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
			return bersaglio{}, fmt.Errorf("porta %q non valida", findingkit.Tronca(p, 10))
		}
		porta = n
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	if u.Path == "" {
		u.Path = "/"
	}
	b := bersaglio{schema: u.Scheme, host: h, porta: porta}
	b.origine = origine(u.Scheme, h, porta)
	u.Host = strings.TrimPrefix(b.origine, u.Scheme+"://")
	b.url = u.String()
	return b, nil
}

// origine compone schema://host[:porta] senza la porta di default.
func origine(schema, host string, porta int) string {
	hp := host
	if strings.Contains(host, ":") {
		hp = "[" + host + "]"
	}
	if (schema == "https" && porta != 443) || (schema == "http" && porta != 80) {
		hp += ":" + strconv.Itoa(porta)
	}
	return schema + "://" + hp
}

// hostValido ammette un IP o un hostname di etichette DNS.
func hostValido(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	for _, e := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if !etichettaDN.MatchString(e) {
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
		return "", fmt.Errorf("URL di partenza mancante: indicala in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.TargetPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	} else if m, ok := v.(map[string]any); ok {
		if u, ok := m["url"].(string); ok {
			v = u
		}
	}
	t := strings.TrimSpace(xform.ToString(v))
	if t == "" {
		return "", fmt.Errorf("URL di partenza vuota nel dato in ingresso")
	}
	return t, nil
}

// risolviSpec ritorna la URL della specifica: dalla config, o dalla porta
// spec (una stringa o un oggetto con url, come l'uscita spec di api-surface).
// Vuota se non c'e'.
func risolviSpec(cfg config, dati map[string]any) (string, error) {
	if s := strings.TrimSpace(cfg.SpecURL); s != "" {
		return s, nil
	}
	v, ok := dati["spec"]
	if !ok || v == nil {
		return "", nil
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x), nil
	case map[string]any:
		if u, ok := x["url"].(string); ok && strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u), nil
		}
	}
	return "", fmt.Errorf("la porta spec non porta una URL: attesa una stringa o un oggetto con url (l'uscita spec di api-surface)")
}
