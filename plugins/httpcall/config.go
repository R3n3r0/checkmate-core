package main

import (
	"encoding/json"
	"fmt"
	neturl "net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/consegna"
)

// maxRisposta limita quanto si legge dalla risposta: un endpoint che restituisce
// un flusso interminabile non deve consumare la memoria del plugin.
const maxRisposta = 4 << 20 // 4 MiB

// maxCorpoInErrore e' quanto del corpo si riporta in un errore: basta a
// diagnosticare, senza riversare pagine intere nello storico dei run.
const maxCorpoInErrore = 300

// Limiti della config.
const (
	maxURL          = 4096
	maxHeader       = 50
	maxValoreHeader = 8 << 10
	maxCorpoFisso   = 1 << 20
	maxSegreti      = 10
	timeoutDefault  = 15 * time.Second
	timeoutMassimo  = 2 * time.Minute
)

// nomeHeader e' la forma di un nome di header (token di RFC 9110).
var nomeHeader = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")

// nomeParametro e' la forma di un parametro di query che porta un segreto.
var nomeParametro = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,100}$`)

type config struct {
	URL     string            `json:"url"`
	Metodo  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	// Corpo fisso; se vuoto e c'e' un dato in ingresso, si invia quello in JSON.
	Corpo string `json:"body"`
	// TimeoutMs limita l'attesa. Default 15s.
	TimeoutMs int `json:"timeout_ms"`
	// ErroreSuStatus fa fallire il nodo sugli status >= 400, invece di
	// restituirli come dato.
	ErroreSuStatus bool `json:"fail_on_error_status"`

	// Segreti, per nome di variabile d'ambiente.
	BearerEnv     string            `json:"bearer_token_env"`
	BasicUtente   string            `json:"basic_user"`
	BasicPassEnv  string            `json:"basic_password_env"`
	HeaderSegreti map[string]string `json:"secret_headers"`
	QuerySegreti  map[string]string `json:"secret_query"`
	PermettiHTTP  bool              `json:"allow_insecure_http"`
}

// richiesta e' la config validata.
type richiesta struct {
	config
	metodo  string
	url     *neturl.URL
	timeout time.Duration
	// header e query con i segreti gia' risolti.
	headerSegreti map[string]string
	querySegreti  map[string]string
	basic         string
	bearer        string
	// valori dei segreti, da togliere da errori e risposta.
	valori []string
}

func (r richiesta) haSegreti() bool { return len(r.valori) > 0 }

func leggiConfig(raw json.RawMessage) (richiesta, error) {
	var r richiesta
	if err := consegna.LeggiConfig(raw, &r.config); err != nil {
		return r, err
	}
	c := &r.config
	c.URL = strings.TrimSpace(c.URL)
	if c.URL == "" {
		return r, fmt.Errorf("URL mancante")
	}
	if len(c.URL) > maxURL {
		return r, fmt.Errorf("URL oltre %d caratteri", maxURL)
	}
	u, err := neturl.Parse(c.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return r, fmt.Errorf("URL non valida: serve una URL http o https assoluta")
	}
	r.url = u
	switch r.metodo = strings.ToUpper(strings.TrimSpace(c.Metodo)); r.metodo {
	case "":
		r.metodo = "POST"
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return r, fmt.Errorf("method %q non valido (GET, POST, PUT, PATCH, DELETE)", consegna.Tronca(c.Metodo, 20))
	}
	r.timeout = timeoutDefault
	if c.TimeoutMs < 0 {
		return r, fmt.Errorf("timeout_ms negativo")
	}
	if c.TimeoutMs > 0 {
		r.timeout = min(time.Duration(c.TimeoutMs)*time.Millisecond, timeoutMassimo)
	}
	if len(c.Corpo) > maxCorpoFisso {
		return r, fmt.Errorf("body oltre %d byte", maxCorpoFisso)
	}
	if len(c.Headers) > maxHeader {
		return r, fmt.Errorf("headers: al massimo %d", maxHeader)
	}
	for k, v := range c.Headers {
		if !nomeHeader.MatchString(k) {
			return r, fmt.Errorf("headers: nome %q non valido", consegna.Tronca(k, 40))
		}
		if len(v) > maxValoreHeader || strings.ContainsAny(v, "\r\n\x00") {
			return r, fmt.Errorf("headers: valore di %s non valido (a capo o troppo lungo)", k)
		}
	}
	if err := r.risolviSegreti(); err != nil {
		return r, err
	}
	return r, nil
}
