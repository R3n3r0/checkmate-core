package main

import "time"

type config struct {
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Porta SSH. Default 22.
	Porta int `json:"port"`
	// Utente e' l'account in sola lettura con cui entrare.
	Utente string `json:"user"`
	// PasswordEnv, ChiaveEnv, PassphraseEnv sono NOMI di variabili
	// d'ambiente (da elencare in PLUGIN_ENV_ALLOW). Almeno uno fra password
	// e chiave privata.
	PasswordEnv   string `json:"password_env"`
	ChiaveEnv     string `json:"private_key_env"`
	PassphraseEnv string `json:"passphrase_env"`
	// KnownHosts e' il contenuto di un file known_hosts; Impronte una lista
	// di impronte SHA256:... accettate per qualunque host. Almeno uno dei due.
	KnownHosts string   `json:"known_hosts"`
	Impronte   []string `json:"host_key_fingerprints"`
	// Controlli: packages, listening, updates, reboot, sshd. Vuoto = tutti
	// tranne sshd, che richiede sudo.
	Controlli []string `json:"checks"`
	// Sudo permette il solo "sudo -n sshd -T". Default false.
	Sudo bool `json:"sudo"`
	// NomiOSV: "source" (default, il pacchetto sorgente, che e' il nome con
	// cui OSV indicizza Debian, Ubuntu, Alpine e le derivate RHEL) o "binary".
	NomiOSV string `json:"osv_names"`
	// MaxPacchetti e' il tetto alle righe dell'inventario. Default 20000.
	MaxPacchetti int  `json:"max_packages"`
	SaltaEOL     bool `json:"skip_eol"`
	// FonteEOL: "online" (endoflife.date via netguard, con la tabella
	// embedded se non risponde) o "embedded".
	FonteEOL string `json:"eol_source"`
	// TimeoutMs limita connessione e handshake. Default 15000, massimo 60000.
	TimeoutMs int `json:"timeout_ms"`
	// TimeoutComandoMs limita ogni comando. Default 60000, massimo 300000.
	TimeoutComandoMs int `json:"command_timeout_ms"`
}

const (
	portaDefault          = 22
	timeoutDefault        = 15 * time.Second
	timeoutMassimo        = time.Minute
	timeoutComandoDefault = time.Minute
	timeoutComandoMassimo = 5 * time.Minute
	maxPacchettiDefault   = 20000
	maxPacchettiMassimo   = 100000
	// attesaEOL e' quanto si aspetta endoflife.date prima di ripiegare sulla
	// tabella embedded.
	attesaEOL = 10 * time.Second
	// maxKnownHosts e' il tetto al contenuto di known_hosts in config.
	maxKnownHosts = 256 << 10
	maxImpronte   = 64

	kind    = "host-config"
	kindEOL = "os-eol"
)

// Controlli disponibili.
const (
	ctrlPacchetti = "packages"
	ctrlAscolto   = "listening"
	ctrlUpdate    = "updates"
	ctrlRiavvio   = "reboot"
	ctrlSSHD      = "sshd"
)

var controlliNoti = []string{ctrlPacchetti, ctrlAscolto, ctrlUpdate, ctrlRiavvio, ctrlSSHD}
