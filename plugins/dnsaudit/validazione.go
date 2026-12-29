package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// validaConfig controlla i limiti della config e applica i default.
func validaConfig(cfg config) (opzioni, error) {
	opz := opzioni{
		maxNS: maxNSDefault, maxAXFR: maxAXFRDefault, avviso: oreAvvisoDefault * time.Hour,
		timeoutQuery: timeoutQueryDefault, timeoutTotale: timeoutDefault, sonda: sondaDefault,
	}
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return opz, fmt.Errorf("timeout_ms %d fuori scala (0-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	if cfg.TimeoutMs > 0 {
		opz.timeoutTotale = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.TimeoutQueryMs < 0 || cfg.TimeoutQueryMs > maxTimeoutQueryMs {
		return opz, fmt.Errorf("query_timeout_ms %d fuori scala (0-%d)", cfg.TimeoutQueryMs, maxTimeoutQueryMs)
	}
	if cfg.TimeoutQueryMs > 0 {
		opz.timeoutQuery = time.Duration(cfg.TimeoutQueryMs) * time.Millisecond
	}
	if cfg.MaxNameserver < 0 || cfg.MaxNameserver > maxNSLimite {
		return opz, fmt.Errorf("max_nameservers %d fuori scala (1-%d)", cfg.MaxNameserver, maxNSLimite)
	}
	if cfg.MaxNameserver > 0 {
		opz.maxNS = cfg.MaxNameserver
	}
	if cfg.MaxRecordAXFR < 0 || cfg.MaxRecordAXFR > maxAXFRLimite {
		return opz, fmt.Errorf("axfr_max_records %d fuori scala (1-%d)", cfg.MaxRecordAXFR, maxAXFRLimite)
	}
	if cfg.MaxRecordAXFR > 0 {
		opz.maxAXFR = cfg.MaxRecordAXFR
	}
	if cfg.OreAvvisoRRSIG < 0 || cfg.OreAvvisoRRSIG > maxOreAvviso {
		return opz, fmt.Errorf("rrsig_warn_hours %d fuori scala (1-%d)", cfg.OreAvvisoRRSIG, maxOreAvviso)
	}
	if cfg.OreAvvisoRRSIG > 0 {
		opz.avviso = time.Duration(cfg.OreAvvisoRRSIG) * time.Hour
	}
	if len(cfg.Controlli) > len(controlli) {
		return opz, fmt.Errorf("checks: %d voci, al massimo %d", len(cfg.Controlli), len(controlli))
	}
	opz.controlli = map[string]bool{}
	for _, c := range cfg.Controlli {
		c = strings.ToLower(strings.TrimSpace(c))
		valido := false
		for _, n := range controlli {
			valido = valido || c == n
		}
		if !valido {
			return opz, fmt.Errorf("checks: %q non e' un controllo (ammessi: %s)", tronca(c, 40), strings.Join(controlli, ", "))
		}
		opz.controlli[c] = true
	}
	if len(opz.controlli) == 0 {
		for _, n := range controlli {
			opz.controlli[n] = true
		}
	}
	if s := strings.TrimSpace(cfg.NomeSonda); s != "" {
		n, err := NormalizzaDominio(s)
		if err != nil {
			return opz, fmt.Errorf("probe_name: %w", err)
		}
		opz.sonda = n
	}
	r, err := ValidaResolver(cfg.Resolver)
	if err != nil {
		return opz, err
	}
	opz.resolver = r
	return opz, nil
}

// sondaEstranea rifiuta una sonda uguale al dominio o sotto di esso: la
// risposta arriverebbe dall'autorita' del nameserver, non dalla ricorsione.
func sondaEstranea(sonda, dominio string) error {
	if sonda == dominio || strings.HasSuffix(sonda, "."+dominio) || strings.HasSuffix(dominio, "."+sonda) {
		return fmt.Errorf("probe_name %q non e' estraneo al dominio %q: scegline uno di un'altra zona", sonda, dominio)
	}
	return nil
}

func risolviDominio(cfg config, dati map[string]any) (string, error) {
	if d := strings.TrimSpace(cfg.Dominio); d != "" {
		return d, nil
	}
	v, ok := xform.SoloValore(dati, "domain")
	if !ok {
		return "", fmt.Errorf("dominio mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.DominioPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	d := strings.TrimSpace(xform.ToString(v))
	if d == "" {
		return "", fmt.Errorf("dominio vuoto nel dato in ingresso")
	}
	return d, nil
}

var nomeValido = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// NormalizzaDominio ricava il dominio da un dominio nudo, una URL o un
// indirizzo email, in minuscolo e senza punto finale. Gli errori non riportano
// la URL: puo' contenere credenziali.
func NormalizzaDominio(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.Contains(s, "://"):
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("URL non valida: %s", netguard.Oscura(s))
		}
		s = u.Hostname()
	case strings.Contains(s, "@"):
		s = s[strings.LastIndex(s, "@")+1:]
	}
	d := strings.TrimSuffix(strings.ToLower(s), ".")
	if len(d) > maxLunghezzaNome || !nomeValido.MatchString(d) {
		return "", fmt.Errorf("dominio non valido: %q — atteso un nome come esempio.it", tronca(d, 80))
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("dominio non valido: %q e' un indirizzo IP", d)
	}
	return d, nil
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
