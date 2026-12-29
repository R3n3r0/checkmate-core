package main

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// validaConfig controlla limiti e forma della config.
func validaConfig(cfg config) (opzioni, error) {
	opz := opzioni{gravita: plugincontract.SeverityMedium, maxByte: maxByteDefault,
		timeoutOggetto: timeoutOggettoDefault, timeoutTotale: timeoutDefault}
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return opz, fmt.Errorf("timeout_ms %d fuori scala (0-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	if cfg.TimeoutMs > 0 {
		opz.timeoutTotale = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.TimeoutOggettoMs < 0 || cfg.TimeoutOggettoMs > maxTimeoutOggettoMs {
		return opz, fmt.Errorf("watch_timeout_ms %d fuori scala (0-%d)", cfg.TimeoutOggettoMs, maxTimeoutOggettoMs)
	}
	if cfg.TimeoutOggettoMs > 0 {
		opz.timeoutOggetto = time.Duration(cfg.TimeoutOggettoMs) * time.Millisecond
	}
	if cfg.MaxByte < 0 || cfg.MaxByte > maxByteLimite {
		return opz, fmt.Errorf("max_body_bytes %d fuori scala (1-%d)", cfg.MaxByte, maxByteLimite)
	}
	if cfg.MaxByte > 0 {
		opz.maxByte = cfg.MaxByte
	}
	if g := strings.TrimSpace(cfg.GravitaCambio); g != "" {
		opz.gravita = plugincontract.Severity(strings.ToLower(g))
		if !opz.gravita.Valid() {
			return opz, fmt.Errorf("drift_severity %q non valida (info, low, medium, high, critical)", tronca(g, 20))
		}
	}
	r, err := ValidaResolver(cfg.Resolver)
	if err != nil {
		return opz, err
	}
	opz.resolver = r

	if len(cfg.Watches) == 0 {
		return opz, fmt.Errorf("watches vuoto: indica almeno un oggetto da sorvegliare")
	}
	if len(cfg.Watches) > maxWatch {
		return opz, fmt.Errorf("watches: %d oggetti, al massimo %d", len(cfg.Watches), maxWatch)
	}
	visti := map[string]bool{}
	for i, w := range cfg.Watches {
		o, err := validaWatch(w)
		if err != nil {
			return opz, fmt.Errorf("watches[%d]: %w", i, err)
		}
		if visti[o.chiave] {
			return opz, fmt.Errorf("watches[%d]: id %q ripetuto", i, o.chiave)
		}
		visti[o.chiave] = true
		opz.oggetti = append(opz.oggetti, o)
	}
	return opz, nil
}

func validaWatch(w watch) (*oggetto, error) {
	o := &oggetto{watch: w}
	o.Tipo = strings.ToLower(strings.TrimSpace(w.Tipo))
	if strings.TrimSpace(w.Bersaglio) == "" {
		return nil, fmt.Errorf("target mancante")
	}
	var err error
	switch o.Tipo {
	case "tls":
		err = preparaTLS(o)
	case "dns":
		err = preparaDNS(o)
	case "http":
		err = preparaHTTP(o)
	default:
		return nil, fmt.Errorf("type %q non valido (tls, dns, http)", tronca(w.Tipo, 20))
	}
	if err != nil {
		return nil, err
	}
	if o.Tipo != "tls" && (w.Porta != 0 || w.SNI != "" || w.ImprontaDi != "") {
		return nil, fmt.Errorf("port, sni e fingerprint_of valgono solo per type tls")
	}
	if o.Tipo != "dns" && len(w.Record) > 0 {
		return nil, fmt.Errorf("records vale solo per type dns")
	}
	if o.Tipo != "http" && (len(w.Ignora) > 0 || w.TLSInsicuro) {
		return nil, fmt.Errorf("ignore e insecure_tls valgono solo per type http")
	}
	if id := strings.TrimSpace(w.ID); id != "" {
		if len(id) > maxLunghezzaID || !idValido.MatchString(id) {
			return nil, fmt.Errorf("id %q non valido: lettere, cifre e . _ : / @ , + = -, al massimo %d caratteri", tronca(id, 40), maxLunghezzaID)
		}
		o.chiave = id
	}
	if len(w.Attese) > maxAttese {
		return nil, fmt.Errorf("expected: %d impronte, al massimo %d", len(w.Attese), maxAttese)
	}
	for _, a := range w.Attese {
		n, err := NormalizzaImpronta(a)
		if err != nil {
			return nil, err
		}
		o.attese = append(o.attese, n)
	}
	return o, nil
}

func contiene(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
