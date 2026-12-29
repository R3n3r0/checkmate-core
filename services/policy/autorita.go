package policy

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// daURL legge una URL con lo schema che finisce in v[i].
func daURL(v string, i int) (string, bool, bool) {
	if !schemiNoti[strings.ToLower(v[:i])] {
		return "", false, false
	}
	autorita := v[i+3:]
	if j := strings.IndexAny(autorita, "/?#"); j >= 0 {
		autorita = autorita[:j]
	}
	// Credenziali e zone si guardano sul testo, prima di url.Parse: il
	// parser le accetterebbe.
	if autorita == "" || strings.ContainsAny(autorita, "@%") {
		return "", false, false
	}
	u, err := url.Parse(v)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host != autorita {
		return "", false, false
	}
	if strings.HasSuffix(autorita, ":") || u.Port() != "" && !portaValida(u.Port()) {
		return "", false, false
	}
	return hostDi(u.Hostname(), strings.HasPrefix(autorita, "["))
}

// senzaSchema legge una rete, o host[:porta] con un percorso facoltativo.
func senzaSchema(v string) (string, bool, bool) {
	autorita, resto := v, ""
	if j := strings.IndexAny(v, "/?#"); j >= 0 {
		autorita, resto = v[:j], v[j:]
	}
	if strings.HasPrefix(resto, "/") {
		if p, err := netip.ParsePrefix(v); err == nil {
			if p.Addr().Zone() != "" {
				return "", false, false
			}
			return senzaMapped(p.Masked()).String(), true, true
		}
		// nome/N, o un indirizzo con una maschera che non si legge
		// (10.0.0.0/33): nmap scansionerebbe la rete intorno all'host.
		primo := resto[1:]
		if j := strings.IndexAny(primo, "/?#"); j >= 0 {
			primo = primo[:j]
		}
		if soloCifre(primo) {
			return "", false, false
		}
	}
	if autorita == "" || strings.Contains(autorita, "%") {
		return "", false, false
	}
	var h string
	parentesi := strings.HasPrefix(autorita, "[")
	switch {
	case parentesi:
		fine := strings.IndexByte(autorita, ']')
		if fine < 0 {
			return "", false, false
		}
		h = autorita[1:fine]
		if dopo := autorita[fine+1:]; dopo != "" && (dopo[0] != ':' || !portaValida(dopo[1:])) {
			return "", false, false
		}
	case strings.Count(autorita, ":") > 1:
		// Un IPv6 senza parentesi: solo l'indirizzo, senza percorso (dopo
		// i ":" non si sa dov'è la porta).
		if resto != "" {
			return "", false, false
		}
		return hostDi(autorita, true)
	default:
		var porta string
		var conPorta bool
		h, porta, conPorta = strings.Cut(autorita, ":")
		if conPorta && !portaValida(porta) {
			return "", false, false
		}
	}
	host, _, ok := hostDi(h, parentesi)
	if !ok {
		return "", false, false
	}
	// Un plugin web legge il valore come https://v: deve trovarci lo stesso
	// host, e nessuna credenziale.
	u, err := url.Parse("https://" + v)
	if err != nil || u.User != nil || u.Host != autorita {
		return "", false, false
	}
	if web, _, ok := hostDi(u.Hostname(), parentesi); !ok || web != host {
		return "", false, false
	}
	return host, false, true
}

// hostDi valida un host già separato da schema, porta e percorso: un
// indirizzo (soloV6: deve essere IPv6, come fra parentesi) o un nome.
func hostDi(h string, soloV6 bool) (string, bool, bool) {
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" || soloV6 && !a.Is6() {
			return "", false, false
		}
		return a.Unmap().String(), false, true
	}
	if soloV6 {
		return "", false, false
	}
	nome := strings.ToLower(strings.TrimSuffix(h, "."))
	if nome == "localhost" || nomeValido(nome) {
		return nome, false, true
	}
	return "", false, false
}

// ultimaNumerica riconosce un'ultima etichetta che inet_aton leggerebbe come
// parte di un indirizzo: solo cifre, o 0x seguito da cifre esadecimali.
var ultimaNumerica = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)

// nomeValido dice se nome, in minuscolo, è un hostname di almeno due
// etichette che nessuno legge come indirizzo.
func nomeValido(nome string) bool {
	if len(nome) > 253 || !strings.Contains(nome, ".") || !NomeDNS(nome) {
		return false
	}
	etichette := strings.Split(nome, ".")
	for _, e := range etichette {
		if len(e) > 63 {
			return false
		}
	}
	return !ultimaNumerica.MatchString(etichette[len(etichette)-1])
}

// portaValida dice se p è una porta di sole cifre fra 1 e 65535.
func portaValida(p string) bool {
	if !soloCifre(p) || len(p) > 5 {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// soloCifre dice se s, non vuota, ha solo cifre decimali.
func soloCifre(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
