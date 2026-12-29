package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugins/xform"
	"regexp"
	"strings"
	"time"
)

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Porta del server NTP. Default 123.
	Porta int `json:"port"`
	// TimeoutMs per richiesta. Default 2000, massimo 5000.
	TimeoutMs int `json:"timeout_ms"`
	// Ritentativi della query client e della READVAR. Default 1, massimo 2.
	// La monlist non si ritenta mai.
	Ritentativi *int `json:"retries"`
	SaltaMode6  bool `json:"skip_mode6"`
	SaltaMode7  bool `json:"skip_monlist"`
	// SilenzioPulito: senza alcuna risposta emettere comunque una lista vuota.
	SilenzioPulito bool `json:"assume_clean_on_silence"`
}

const (
	portaDefault   = 123
	timeoutDefault = 2 * time.Second
	maxTimeoutMs   = 5000
	ritentiDefault = 1
	maxRitentativi = 2
	maxNome        = 253
	durataMassima  = 2 * time.Minute

	maxPacchetto = 2048 // un datagramma NTP o di controllo sta in 500 byte
	// Tetti della READVAR: frammenti e byte di dati riassemblati.
	maxFrammenti6 = 16
	maxDati6      = 16 << 10
	maxVariabili  = 100
	// Tetti della monlist: la risposta completa e' fino a 100 pacchetti da
	// 440 byte; per sapere che il server amplifica ne bastano molti meno.
	maxPacchetti7 = 20
	maxByte7      = 16 << 10
	// silenzio7 chiude la lettura della monlist dopo l'ultimo pacchetto.
	silenzio7 = 500 * time.Millisecond

	lunghezzaMonlist = 48 // header di 8 byte e 40 di dati a zero, come ntpdc

	// Differenza fra l'epoca NTP (1900) e quella Unix (1970), in secondi.
	epocaNTP = 2208988800
	kind     = "ntp"
)

var hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

type opzioni struct {
	Host        string
	Porta       int
	Timeout     time.Duration
	Ritentativi int
	Mode6       bool
	Mode7       bool
}

func leggiConfig(raw json.RawMessage) (config, opzioni, error) {
	var cfg config
	o := opzioni{Porta: portaDefault, Timeout: timeoutDefault, Ritentativi: ritentiDefault}
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, o, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Porta != 0 {
		if cfg.Porta < 1 || cfg.Porta > 65535 {
			return cfg, o, fmt.Errorf("port %d fuori scala (1-65535)", cfg.Porta)
		}
		o.Porta = cfg.Porta
	}
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return cfg, o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.Ritentativi != nil {
		if *cfg.Ritentativi < 0 || *cfg.Ritentativi > maxRitentativi {
			return cfg, o, fmt.Errorf("retries %d fuori scala (0-%d)", *cfg.Ritentativi, maxRitentativi)
		}
		o.Ritentativi = *cfg.Ritentativi
	}
	o.Mode6, o.Mode7 = !cfg.SaltaMode6, !cfg.SaltaMode7
	return cfg, o, nil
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
