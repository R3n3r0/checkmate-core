package nlbuilder

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
)

// esplicito dice se la richiesta nomina h, o un dominio che lo contiene:
// portale.acme.it è esplicito se la richiesta dice acme.it (un sottodominio
// di un dominio indicato è nel perimetro). Un suffisso di una sola parola
// (it, com) non basta.
func (c *controllo) esplicito(h string) bool {
	if contieneParola(c.richiesta, h) {
		return true
	}
	if _, err := netip.ParseAddr(h); err == nil || strings.Contains(h, "/") || strings.Contains(h, "@") {
		return false
	}
	parti := strings.Split(h, ".")
	for i := 1; i+2 <= len(parti); i++ {
		if contieneParola(c.richiesta, strings.Join(parti[i:], ".")) {
			return true
		}
	}
	return false
}

// contieneParola cerca s nel testo come parola intera: "cme.it" non è in
// "acme.it", "10.0.0.1" non è in "10.0.0.10". Un punto finale (di frase)
// dopo s va bene.
func contieneParola(testo, s string) bool {
	if s == "" {
		return false
	}
	parte := func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.' || b == '@' || b >= 0x80
	}
	for da := 0; ; {
		i := strings.Index(testo[da:], s)
		if i < 0 {
			return false
		}
		i += da
		fine := i + len(s)
		primaOK := i == 0 || !parte(testo[i-1])
		dopoOK := fine == len(testo) || !parte(testo[fine]) ||
			(testo[fine] == '.' && (fine+1 == len(testo) || !parte(testo[fine+1])))
		if primaOK && dopoOK {
			return true
		}
		da = i + 1
	}
}

func nomeCampo(c string) string {
	if c == "" {
		return "un valore"
	}
	return c
}

// bersaglioDi riconosce in t un bersaglio e ritorna la parte che deve
// comparire nella richiesta (l'host di una URL, la rete di un CIDR) e che
// cosa è. IP, reti, URL ed email si riconoscono ovunque; un nome di dominio
// solo in un campo da bersaglio (altrove "evidence.cves" sembrerebbe un
// dominio).
func bersaglioDi(t string, campoBersaglio bool) (string, string) {
	if ip, err := netip.ParseAddr(t); err == nil {
		return ip.String(), "l'indirizzo"
	}
	if p, err := netip.ParsePrefix(t); err == nil {
		return p.String(), "la rete"
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname(), "l'host della URL"
		}
	}
	if emailRe.MatchString(t) {
		return t, "il destinatario"
	}
	if campoBersaglio {
		d := strings.ToLower(strings.TrimSuffix(t, "."))
		if dominioRe.MatchString(d) {
			return strings.TrimPrefix(d, "*."), "il dominio"
		}
		// host:porta
		if h, _, ok := strings.Cut(d, ":"); ok && dominioRe.MatchString(h) {
			return h, "l'host"
		}
	}
	return "", ""
}

func vuoto(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	case bool:
		return !x
	}
	return false
}

// stringheSchema raccoglie le stringhe che lo schema della config del
// plugin già contiene (default, enum, examples, const), a ogni livello: un
// default come https://api.shodan.io non è un bersaglio inventato dal
// modello.
func stringheSchema(raw json.RawMessage) []string {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var giu func(x any, raccogli bool)
	giu = func(x any, raccogli bool) {
		switch t := x.(type) {
		case map[string]any:
			for k, sub := range t {
				giu(sub, raccogli || k == "default" || k == "enum" || k == "examples" || k == "const")
			}
		case []any:
			for _, sub := range t {
				giu(sub, raccogli)
			}
		case string:
			if raccogli {
				out = append(out, t)
			}
		}
	}
	giu(v, false)
	return out
}
