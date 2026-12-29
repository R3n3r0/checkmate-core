package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Porta del servizio SMTP. Default 25.
	Porta int `json:"port"`
	// HeloName e' il nome presentato con EHLO/HELO.
	HeloName string `json:"helo_name"`
	// TimeoutMs limita l'intero dialogo (fino a due connessioni). Default
	// 15000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// TestRelay abilita il test di open relay. Default false.
	TestRelay bool `json:"test_relay"`
	// RelayFrom e RelayTo sono mittente e destinatario del test: RelayTo deve
	// essere un indirizzo esterno controllato dall'operatore.
	RelayFrom string `json:"relay_from"`
	RelayTo   string `json:"relay_to"`
}

const (
	portaDefault   = 25
	heloDefault    = "checkmate.invalid"
	timeoutDefault = 15 * time.Second
	timeoutMassimo = 2 * time.Minute

	// Limiti del dialogo: il server e' il bersaglio, non una controparte fidata.
	maxRiga          = 2048 // RFC 5321 ne ammette 512: margine per i server prolissi
	maxRigheRisposta = 100
	maxEstensioni    = 50
	maxTesto         = 300 // caratteri di una risposta riportati nel risultato
	maxNome          = 253
	maxIndirizzo     = 254

	// nomeVRFY e' il nome innocuo usato per provare VRFY: esiste per RFC 5321
	// su ogni server di posta, e chiederlo non rivela nulla di riservato.
	nomeVRFY = "postmaster"
	kind     = "smtp"
)

var (
	// hostValido ammette hostname e IP (anche IPv6), niente spazi ne' opzioni.
	hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
	// nomeValido e' un hostname DNS, per helo_name.
	nomeValido = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)
	// indirizzoValido e' un indirizzo di posta senza caratteri che possano
	// chiudere la parentesi angolare o spezzare il comando (spazi, CR, LF, <>).
	indirizzoValido = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Porta == 0 {
		cfg.Porta = portaDefault
	}
	if cfg.Porta < 1 || cfg.Porta > 65535 {
		return cfg, fmt.Errorf("port %d fuori scala (1-65535)", cfg.Porta)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	cfg.HeloName = strings.TrimSpace(cfg.HeloName)
	if cfg.HeloName == "" {
		cfg.HeloName = heloDefault
	}
	if len(cfg.HeloName) > maxNome || !nomeValido.MatchString(cfg.HeloName) {
		return cfg, fmt.Errorf("helo_name non valido: atteso un hostname")
	}
	cfg.RelayFrom, cfg.RelayTo = strings.TrimSpace(cfg.RelayFrom), strings.TrimSpace(cfg.RelayTo)
	for _, c := range []struct{ nome, val string }{{"relay_from", cfg.RelayFrom}, {"relay_to", cfg.RelayTo}} {
		if c.val == "" {
			if cfg.TestRelay {
				return cfg, fmt.Errorf("%s obbligatorio con test_relay", c.nome)
			}
			continue
		}
		if len(c.val) > maxIndirizzo || !indirizzoValido.MatchString(c.val) {
			return cfg, fmt.Errorf("%s non valido: atteso un indirizzo di posta (nome@dominio)", c.nome)
		}
	}
	return cfg, nil
}

func risolviHost(cfg config, dati map[string]any) (string, error) {
	h := strings.TrimSpace(cfg.Host)
	if h == "" {
		v, ok := xform.SoloValore(dati, "host")
		if !ok {
			return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
		}
		if p := strings.TrimSpace(cfg.HostPath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		}
		if _, ok := v.(string); !ok {
			return "", fmt.Errorf("l'host in ingresso non e' una stringa: indica host_path")
		}
		h = strings.TrimSpace(xform.ToString(v))
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return "", fmt.Errorf("host vuoto")
	}
	if len(h) > maxNome || !hostValido.MatchString(h) {
		return "", fmt.Errorf("host non valido: %q — ammessi hostname e IP", tronca(h, 80))
	}
	return h, nil
}
