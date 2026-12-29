package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

// valida applica default e tetti. leggiChiave falso (negli esempi del
// manifest) non legge la variabile d'ambiente.
func valida(cfg config, leggiChiave bool) (opzioni, error) {
	o := opzioni{Servizi: map[int]string{}, Tutti: cfg.AllAddresses == nil || *cfg.AllAddresses,
		JARM: cfg.JARM == nil || *cfg.JARM, Revoca: cfg.Revocation == nil || *cfg.Revocation, SSLBL: cfg.SSLBL}
	if len(cfg.Ports) > maxPorte {
		return o, fmt.Errorf("ports: al massimo %d porte", maxPorte)
	}
	viste := map[int]bool{}
	for _, p := range cfg.Ports {
		if p < 1 || p > 65535 {
			return o, fmt.Errorf("porta %d fuori intervallo (1-65535)", p)
		}
		if !viste[p] {
			viste[p] = true
			o.Porte = append(o.Porte, p)
		}
	}
	if len(cfg.StartTLS) > maxPorte {
		return o, fmt.Errorf("starttls: al massimo %d porte", maxPorte)
	}
	for k, v := range cfg.StartTLS {
		p, err := strconv.Atoi(strings.TrimSpace(k))
		if err != nil || p < 1 || p > 65535 {
			return o, fmt.Errorf("starttls: %q non e' una porta", tronca(k, 20))
		}
		v = strings.ToLower(strings.TrimSpace(v))
		if !contiene(serviziNoti, v) {
			return o, fmt.Errorf("starttls: servizio %q sconosciuto (ammessi %s)", tronca(v, 20), strings.Join(serviziNoti, ", "))
		}
		o.Servizi[p] = v
	}
	if s := strings.TrimSuffix(strings.TrimSpace(cfg.SNI), "."); s != "" {
		if len(s) > maxLunghezzaNome || !nomeValido.MatchString(s) {
			return o, fmt.Errorf("sni non valido: atteso un hostname")
		}
		o.SNI = strings.ToLower(s)
	}
	if len(cfg.Versions) == 0 {
		o.Versioni = versioniTutte
	} else {
		scelte := map[uint16]bool{}
		for _, v := range cfg.Versions {
			id, ok := versioneDa(strings.ToLower(strings.TrimSpace(v)))
			if !ok {
				return o, fmt.Errorf("versione %q sconosciuta (ammesse ssl3, tls1.0, tls1.1, tls1.2, tls1.3)", tronca(v, 20))
			}
			scelte[id] = true
		}
		for _, v := range versioniTutte {
			if scelte[v] {
				o.Versioni = append(o.Versioni, v)
			}
		}
	}
	var err error
	if o.MaxInd, err = enrich.Intervallo("max_addresses", cfg.MaxAddresses, indirizziDefault, 1, maxIndirizzi); err != nil {
		return o, err
	}
	if o.MaxHS, err = enrich.Intervallo("max_handshakes", cfg.MaxHandshakes, handshakeDefault, minHandshake, maxHandshake); err != nil {
		return o, err
	}
	if cfg.DelayMs < 0 || cfg.DelayMs > maxPausaMs {
		return o, fmt.Errorf("delay_ms %d fuori scala (0-%d)", cfg.DelayMs, maxPausaMs)
	}
	o.Pausa = time.Duration(cfg.DelayMs) * time.Millisecond
	if cfg.HandshakeTimeoutMs < 0 || time.Duration(cfg.HandshakeTimeoutMs)*time.Millisecond > timeoutHSMassimo {
		return o, fmt.Errorf("handshake_timeout_ms %d fuori scala (1-%d)", cfg.HandshakeTimeoutMs, timeoutHSMassimo.Milliseconds())
	}
	o.TimeoutHS = timeoutHSDefault
	if cfg.HandshakeTimeoutMs > 0 {
		o.TimeoutHS = time.Duration(cfg.HandshakeTimeoutMs) * time.Millisecond
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	o.Timeout = timeoutDefault
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.SSLBLKeyEnv != "" && !cfg.SSLBL {
		return o, fmt.Errorf("sslbl_key_env ha senso solo con sslbl attivo")
	}
	if cfg.SSLBLKeyEnv != "" && !nomeVariabile.MatchString(cfg.SSLBLKeyEnv) {
		return o, fmt.Errorf("sslbl_key_env deve essere il nome di una variabile d'ambiente, non il suo valore")
	}
	if leggiChiave {
		if o.ChiaveSSLBL, err = enrich.Chiave("sslbl_key_env", cfg.SSLBLKeyEnv, false); err != nil {
			return o, err
		}
	}
	return o, nil
}

func versioneDa(s string) (uint16, bool) {
	for id, n := range nomiVersione {
		if n == s {
			return id, true
		}
	}
	return 0, false
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
