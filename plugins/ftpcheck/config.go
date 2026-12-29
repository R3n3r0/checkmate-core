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
	// Porta del servizio FTP. Default 21.
	Porta int `json:"port"`
	// TimeoutMs limita l'intero controllo. Default 15000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
	// PasswordAnonima e' l'indirizzo mandato con PASS, per convenzione una mail.
	PasswordAnonima string `json:"anonymous_password"`
	// SaltaLista disattiva PWD e LIST dopo un login anonimo riuscito.
	SaltaLista bool `json:"skip_list"`
}

const (
	portaDefault    = 21
	passwordDefault = "checkmate@example.com"
	timeoutDefault  = 15 * time.Second
	timeoutMassimo  = 2 * time.Minute

	maxRiga          = 2048
	maxRigheRisposta = 200
	maxVoci          = 50       // voci del LIST riportate
	maxByteLista     = 64 << 10 // byte letti dalla connessione dati
	maxTesto         = 300
	maxNome          = 253
	maxPassword      = 254
	// attesaFineLista e' quanto si aspetta il 226 dopo aver chiuso la
	// connessione dati.
	attesaFineLista = 3 * time.Second

	kind = "ftp"
)

var (
	hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
	// La password anonima e' per convenzione un indirizzo di posta: nessuno
	// spazio, CR o LF che possa aggiungere comandi.
	passwordValida = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}$`)
	// epsv e pasv leggono la porta dati dalle risposte 229 e 227.
	epsv = regexp.MustCompile(`\(([!-~])([!-~])([!-~])(\d{1,5})([!-~])\)`)
	pasv = regexp.MustCompile(`(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})`)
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
	cfg.PasswordAnonima = strings.TrimSpace(cfg.PasswordAnonima)
	if cfg.PasswordAnonima == "" {
		cfg.PasswordAnonima = passwordDefault
	}
	if len(cfg.PasswordAnonima) > maxPassword || !passwordValida.MatchString(cfg.PasswordAnonima) {
		return cfg, fmt.Errorf("anonymous_password non valida: atteso un indirizzo di posta (nome@dominio)")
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
