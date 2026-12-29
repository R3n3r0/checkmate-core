package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/findingkit"
)

// hostValido ammette hostname e IP (anche IPv6), niente spazi ne' opzioni.
var hostValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)

// utenteValido: i nomi utente POSIX e quelli di dominio (utente@dominio).
var utenteValido = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)

var improntaValida = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// opzioni e' la config validata, con i segreti letti.
type opzioni struct {
	cfg        config
	porta      int
	controlli  map[string]bool
	password   string
	chiave     []byte
	passphrase []byte
	attese     *chiaviAttese
	timeout    time.Duration
	timeoutCmd time.Duration
	maxPacc    int
}

// leggiConfig valida la config senza leggere i segreti: e' la stessa
// validazione che fanno gli esempi del manifest.
func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	cfg.Utente = strings.TrimSpace(cfg.Utente)
	if cfg.Utente == "" {
		return cfg, fmt.Errorf("user mancante: indica l'account in sola lettura con cui entrare")
	}
	if !utenteValido.MatchString(cfg.Utente) {
		return cfg, fmt.Errorf("user %q non valido", findingkit.Tronca(cfg.Utente, 40))
	}
	if cfg.Porta < 0 || cfg.Porta > 65535 {
		return cfg, fmt.Errorf("port %d non valida (1-65535)", cfg.Porta)
	}
	for campo, nome := range map[string]string{"password_env": cfg.PasswordEnv, "private_key_env": cfg.ChiaveEnv, "passphrase_env": cfg.PassphraseEnv} {
		if n := strings.TrimSpace(nome); n != "" && !nomeVariabile.MatchString(n) {
			return cfg, fmt.Errorf("%s deve essere il nome di una variabile d'ambiente, non il suo valore", campo)
		}
	}
	if strings.TrimSpace(cfg.PasswordEnv) == "" && strings.TrimSpace(cfg.ChiaveEnv) == "" {
		return cfg, fmt.Errorf("credenziali mancanti: indica password_env o private_key_env (nomi di variabili d'ambiente)")
	}
	if strings.TrimSpace(cfg.PassphraseEnv) != "" && strings.TrimSpace(cfg.ChiaveEnv) == "" {
		return cfg, fmt.Errorf("passphrase_env senza private_key_env")
	}
	if len(cfg.KnownHosts) > maxKnownHosts {
		return cfg, fmt.Errorf("known_hosts oltre %d KiB", maxKnownHosts>>10)
	}
	if len(cfg.Impronte) > maxImpronte {
		return cfg, fmt.Errorf("host_key_fingerprints: al massimo %d impronte", maxImpronte)
	}
	for _, f := range cfg.Impronte {
		if !improntaValida.MatchString(strings.TrimSpace(f)) {
			return cfg, fmt.Errorf("impronta %q non valida: attesa la forma SHA256:<43 caratteri base64> di ssh-keygen -lf", findingkit.Tronca(f, 60))
		}
	}
	if strings.TrimSpace(cfg.KnownHosts) == "" && len(cfg.Impronte) == 0 {
		return cfg, fmt.Errorf("chiave host obbligatoria: indica known_hosts o host_key_fingerprints (niente fiducia alla prima connessione)")
	}
	if _, err := parseKnownHosts(cfg.KnownHosts); err != nil {
		return cfg, err
	}
	visti := map[string]bool{}
	for _, c := range cfg.Controlli {
		if !contiene(controlliNoti, c) {
			return cfg, fmt.Errorf("controllo %q sconosciuto (%s)", findingkit.Tronca(c, 30), strings.Join(controlliNoti, ", "))
		}
		if visti[c] {
			return cfg, fmt.Errorf("controllo %q ripetuto", c)
		}
		visti[c] = true
	}
	if visti[ctrlSSHD] && !cfg.Sudo {
		return cfg, fmt.Errorf("il controllo sshd richiede sudo: true (sshd -T legge le chiavi host, serve root)")
	}
	switch cfg.NomiOSV {
	case "":
		cfg.NomiOSV = "source"
	case "source", "binary":
	default:
		return cfg, fmt.Errorf("osv_names %q non valido (source, binary)", cfg.NomiOSV)
	}
	switch cfg.FonteEOL {
	case "":
		cfg.FonteEOL = "online"
	case "online", "embedded":
	default:
		return cfg, fmt.Errorf("eol_source %q non valida (online, embedded)", cfg.FonteEOL)
	}
	if cfg.MaxPacchetti < 0 || cfg.MaxPacchetti > maxPacchettiMassimo {
		return cfg, fmt.Errorf("max_packages %d fuori scala (1-%d)", cfg.MaxPacchetti, maxPacchettiMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.TimeoutComandoMs < 0 || time.Duration(cfg.TimeoutComandoMs)*time.Millisecond > timeoutComandoMassimo {
		return cfg, fmt.Errorf("command_timeout_ms %d fuori scala (1-%d)", cfg.TimeoutComandoMs, timeoutComandoMassimo.Milliseconds())
	}
	return cfg, nil
}

// preparaOpzioni aggiunge alla config validata i segreti e le chiavi attese.
func preparaOpzioni(cfg config) (opzioni, error) {
	o := opzioni{cfg: cfg, porta: cfg.Porta, timeout: timeoutDefault, timeoutCmd: timeoutComandoDefault, maxPacc: maxPacchettiDefault}
	if o.porta == 0 {
		o.porta = portaDefault
	}
	if cfg.TimeoutMs > 0 {
		o.timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	if cfg.TimeoutComandoMs > 0 {
		o.timeoutCmd = time.Duration(cfg.TimeoutComandoMs) * time.Millisecond
	}
	if cfg.MaxPacchetti > 0 {
		o.maxPacc = cfg.MaxPacchetti
	}
	o.controlli = map[string]bool{}
	if len(cfg.Controlli) == 0 {
		for _, c := range controlliNoti {
			if c != ctrlSSHD || cfg.Sudo {
				o.controlli[c] = true
			}
		}
	}
	for _, c := range cfg.Controlli {
		o.controlli[c] = true
	}
	var err error
	if o.password, err = segreto("password_env", cfg.PasswordEnv, 1024, false); err != nil {
		return o, err
	}
	k, err := segreto("private_key_env", cfg.ChiaveEnv, 64<<10, true)
	if err != nil {
		return o, err
	}
	o.chiave = []byte(k)
	p, err := segreto("passphrase_env", cfg.PassphraseEnv, 1024, false)
	if err != nil {
		return o, err
	}
	o.passphrase = []byte(p)
	voci, _ := parseKnownHosts(cfg.KnownHosts)
	o.attese = &chiaviAttese{voci: voci}
	for _, f := range cfg.Impronte {
		o.attese.impronte = append(o.attese.impronte, strings.TrimSpace(f))
	}
	return o, nil
}

// segreto legge la variabile d'ambiente il cui nome e' nel campo. Nome vuoto
// = nessun segreto; nome indicato e variabile vuota = errore, perche' andare
// avanti senza cambierebbe il comportamento senza che l'utente lo sappia.
// L'errore cita il nome della variabile, mai il valore. multiriga ammette i
// fine riga (una chiave PEM).
func segreto(campo, nome string, max int, multiriga bool) (string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" {
		return "", nil
	}
	v := os.Getenv(nome)
	if !multiriga {
		v = strings.TrimSpace(v)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("la variabile d'ambiente %q indicata in %s e' vuota o non impostata (va elencata anche in PLUGIN_ENV_ALLOW)", nome, campo)
	}
	if len(v) > max || strings.ContainsRune(v, 0) || (!multiriga && strings.ContainsAny(v, "\r\n")) {
		return "", fmt.Errorf("la variabile d'ambiente %q indicata in %s non contiene un valore valido", nome, campo)
	}
	return v, nil
}
