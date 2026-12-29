package enrich

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Config

// LeggiConfig decodifica la config rifiutando i campi sconosciuti: un refuso
// non deve passare inosservato.
func LeggiConfig(raw json.RawMessage, dst any) error {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("config non valida: %w", err)
	}
	return nil
}

// Timeout converte timeout_ms con il default e il tetto comuni.
func Timeout(ms int) (time.Duration, error) {
	if ms < 0 || time.Duration(ms)*time.Millisecond > TimeoutMassimo {
		return 0, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", ms, TimeoutMassimo.Milliseconds())
	}
	if ms == 0 {
		return TimeoutMassimo, nil
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// Intervallo applica default e limiti a un intero della config.
func Intervallo(nome string, v, def, min, max int) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < min || v > max {
		return 0, fmt.Errorf("%s %d fuori scala (%d-%d)", nome, v, min, max)
	}
	return v, nil
}

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// Chiave legge un segreto dalla variabile d'ambiente il cui NOME e' nel campo
// campo della config. Con obbligatoria e nome vuoto e' un errore; con un
// nome indicato e la variabile vuota pure: andare avanti senza chiave
// cambierebbe il comportamento senza che l'utente lo sappia. L'errore cita il
// nome della variabile, mai il valore.
func Chiave(campo, nome string, obbligatoria bool) (string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" {
		if obbligatoria {
			return "", fmt.Errorf("%s mancante: indica il nome della variabile d'ambiente con la chiave (da elencare in PLUGIN_ENV_ALLOW)", campo)
		}
		return "", nil
	}
	if !nomeVariabile.MatchString(nome) {
		return "", fmt.Errorf("%s deve essere il nome di una variabile d'ambiente, non il suo valore", campo)
	}
	v := strings.TrimSpace(os.Getenv(nome))
	if v == "" {
		return "", fmt.Errorf("la variabile d'ambiente %q indicata in %s e' vuota o non impostata (va elencata anche in PLUGIN_ENV_ALLOW)", nome, campo)
	}
	if strings.ContainsAny(v, "\r\n\x00") || len(v) > 512 {
		return "", fmt.Errorf("la variabile d'ambiente %q indicata in %s non contiene una chiave valida", nome, campo)
	}
	return v, nil
}

// BaseURL ritorna la URL della fonte: quella predefinita o quella della
// variabile env, che esiste per i test. Non e' nella config del nodo: chi
// modifica un workflow potrebbe dirottare le richieste, chiave compresa,
// verso un proprio server.
func BaseURL(env, predefinita string) (string, error) {
	v := strings.TrimSpace(os.Getenv(env))
	if v == "" {
		return predefinita, nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", fmt.Errorf("%s non e' una URL http(s) valida", env)
	}
	return strings.TrimRight(v, "/"), nil
}
