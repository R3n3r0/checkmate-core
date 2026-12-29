package enrich

import (
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// Asset

// Asset e' un bersaglio validato: un IP o un nome di dominio.
type Asset struct {
	// Nome e' la forma canonica: l'IP (netip) o il dominio in minuscolo,
	// senza punto finale. E' l'asset dei finding prodotti dal plugin.
	Nome string
	// IP e' valido se l'asset e' un indirizzo.
	IP netip.Addr
}

// Dominio dice se l'asset e' un nome e non un IP.
func (a Asset) Dominio() bool { return !a.IP.IsValid() }

var etichetta = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidaDominio controlla un nome di dominio (ASCII o punycode, almeno due
// etichette, al massimo 253 caratteri). Ritorna la forma canonica.
func ValidaDominio(s string) (string, bool) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	parti := strings.Split(s, ".")
	if len(parti) < 2 {
		return "", false
	}
	for _, p := range parti {
		if !etichetta.MatchString(p) {
			return "", false
		}
	}
	// Il TLD non e' tutto numerico: "10.0.0" non e' un dominio.
	tld := parti[len(parti)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return "", false
	}
	return s, true
}

// ParseAsset riconosce un IP, un dominio, una URL o host:porta e ne estrae
// il bersaglio. Gli IP con zona sono rifiutati.
func ParseAsset(s string) (Asset, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2048 {
		return Asset{}, false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return Asset{}, false
		}
		s = u.Hostname()
	} else if h, _, err := splitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return Asset{}, false
		}
		ip = ip.Unmap()
		return Asset{Nome: ip.String(), IP: ip}, true
	}
	if d, ok := ValidaDominio(s); ok {
		return Asset{Nome: d}, true
	}
	return Asset{}, false
}

// splitHostPort accetta "host:porta" e "[v6]:porta", ma non un IPv6 nudo.
func splitHostPort(s string) (string, string, error) {
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		return "", "", errors.New("ipv6")
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", "", errors.New("senza porta")
	}
	return s[:i], s[i+1:], nil
}

// Asset raccolti dagli ingressi.
type Raccolta struct {
	Asset []Asset
	// NonValidi sono i valori scartati (al massimo 20, per il sommario).
	NonValidi []string
	// Oltre e' il numero di asset oltre il tetto, non controllati.
	Oltre int
}

// RaccogliAsset estrae gli asset dalla porta "assets" (una stringa con piu'
// valori separati da virgole o spazi, una lista di stringhe, oggetti con un
// campo host, ip, asset, domain o address, il result di nmap-scan) e dagli
// asset dei finding. Ordine di arrivo, senza doppioni, al massimo max: oltre
// e' un errore, non un taglio silenzioso.
func RaccogliAsset(dati map[string]any, fs []plugincontract.Finding, max int) (Raccolta, error) {
	var r Raccolta
	visti := map[string]bool{}
	var valori []string
	if v, ok := dati[PortaAsset]; ok && v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			return r, fmt.Errorf("asset in ingresso non serializzabili")
		}
		var generico any
		_ = json.Unmarshal(b, &generico)
		valori = appiattisci(generico, valori, 0)
		if len(valori) > MaxFindingsIngresso {
			return r, fmt.Errorf("troppi asset in ingresso (%d, massimo %d)", len(valori), MaxFindingsIngresso)
		}
	}
	for _, f := range fs {
		valori = append(valori, f.Asset)
	}
	for _, s := range valori {
		a, ok := ParseAsset(s)
		if !ok {
			if len(r.NonValidi) < 20 && strings.TrimSpace(s) != "" {
				r.NonValidi = append(r.NonValidi, tronca(s, 80))
			}
			continue
		}
		if visti[a.Nome] {
			continue
		}
		visti[a.Nome] = true
		r.Asset = append(r.Asset, a)
	}
	if len(r.Asset) > max {
		return r, fmt.Errorf("%d asset da controllare, oltre il massimo di %d (alza max_assets o filtra a monte)", len(r.Asset), max)
	}
	return r, nil
}

func appiattisci(v any, out []string, prof int) []string {
	if prof > 3 {
		return out
	}
	switch t := v.(type) {
	case string:
		out = append(out, strings.FieldsFunc(t, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
		})...)
	case []any:
		for _, x := range t {
			out = appiattisci(x, out, prof+1)
		}
	case map[string]any:
		for _, k := range []string{"host", "ip", "asset", "domain", "address", "addr"} {
			if s, ok := t[k].(string); ok && strings.TrimSpace(s) != "" {
				return append(out, s)
			}
		}
		if h, ok := t["hosts"]; ok {
			return appiattisci(h, out, prof+1)
		}
	}
	return out
}

func tronca(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Tronca taglia s a n caratteri, con un'ellissi.
func Tronca(s string, n int) string { return tronca(s, n) }
