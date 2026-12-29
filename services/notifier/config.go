package notifier

import (
	"time"
)

// Canali ammessi: gli stessi nomi del plugin notify.
const (
	CanaleWebhook   = "webhook"
	CanaleSlack     = "slack"
	CanaleTeams     = "teams"
	CanalePagerDuty = "pagerduty"
	CanaleEmail     = "email"
)

// Modi TLS per l'email (come notify).
const (
	TLSStartTLS  = "starttls"
	TLSImplicito = "implicit"
	TLSNessuno   = "none"
)

// Default della config.
const (
	defaultTimeoutMs            = 15000
	defaultPortaSMTP            = 587
	defaultAnticipoMinuti       = 60
	maxTimeoutMs                = 120000
	maxAnticipoMinuti           = 7 * 24 * 60 // una settimana
	maxDestinatari              = 50
	maxCorpoRisposta      int64 = 64 << 10
)

// Config è la configurazione della notifica delle approvazioni: si salva come
// JSON in una riga model.Setting (services/settings). Non contiene MAI un
// segreto, solo il NOME della variabile d'ambiente da cui leggerlo (*_env).
type Config struct {
	// Enabled accende la notifica: predefinito spento.
	Enabled bool `json:"enabled"`
	// Channel è il canale: webhook | slack | teams | pagerduty | email.
	Channel string `json:"channel"`

	// --- webhook / slack / teams ---
	// URL è la destinazione in chiaro (solo webhook, e solo se non è un
	// segreto); URLEnv è il nome della variabile che la contiene. Per Slack e
	// Teams la URL È il segreto: va in URLEnv.
	URL    string `json:"url,omitempty"`
	URLEnv string `json:"url_env,omitempty"`

	// --- pagerduty ---
	// RoutingKeyEnv è il nome della variabile con la integration key
	// (Events API v2).
	RoutingKeyEnv string `json:"routing_key_env,omitempty"`

	// --- email ---
	SMTPHost        string   `json:"smtp_host,omitempty"`
	SMTPPort        int      `json:"smtp_port,omitempty"`
	SMTPUser        string   `json:"smtp_user,omitempty"`
	SMTPPasswordEnv string   `json:"smtp_password_env,omitempty"`
	From            string   `json:"from,omitempty"`
	To              []string `json:"to,omitempty"`
	TLS             string   `json:"tls,omitempty"`            // starttls | implicit | none
	AllowInsecure   bool     `json:"allow_insecure,omitempty"` // solo per tls=none

	// --- eventi ---
	// OnOpen notifica all'apertura della richiesta; Reminder manda un
	// promemoria prima della scadenza, ReminderBeforeMinutes quanto prima.
	OnOpen                bool `json:"on_open"`
	Reminder              bool `json:"reminder"`
	ReminderBeforeMinutes int  `json:"reminder_before_minutes,omitempty"`

	TimeoutMs int `json:"timeout_ms,omitempty"`
}

// Default è la configurazione predefinita: spenta, ma con i valori di
// comodo già impostati per il form della console.
func Default() Config {
	return Config{
		Enabled:               false,
		Channel:               CanaleWebhook,
		SMTPPort:              defaultPortaSMTP,
		TLS:                   TLSStartTLS,
		OnOpen:                true,
		Reminder:              false,
		ReminderBeforeMinutes: defaultAnticipoMinuti,
		TimeoutMs:             defaultTimeoutMs,
	}
}

// timeout è il timeout di un invio.
func (c Config) timeout() time.Duration {
	if c.TimeoutMs <= 0 {
		return defaultTimeoutMs * time.Millisecond
	}
	return time.Duration(c.TimeoutMs) * time.Millisecond
}

// anticipoPromemoria è quanto prima della scadenza mandare il promemoria.
func (c Config) anticipoPromemoria() time.Duration {
	m := c.ReminderBeforeMinutes
	if m <= 0 {
		m = defaultAnticipoMinuti
	}
	return time.Duration(m) * time.Minute
}
