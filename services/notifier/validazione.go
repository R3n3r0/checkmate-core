package notifier

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/consegna"
	"strings"
)

// ErrValidazione avvolge gli errori dovuti ai valori della config: chi la
// salva (services/settings) lo riconosce e risponde 400.
var ErrValidazione = errors.New("configurazione della notifica non valida")

func invalida(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrValidazione, fmt.Sprintf(format, a...))
}

// Normalizza ripulisce gli spazi e applica i default dei campi vuoti, senza
// validare: comodo prima di salvare o leggere.
func (c *Config) Normalizza() {
	c.Channel = strings.ToLower(strings.TrimSpace(c.Channel))
	if c.Channel == "" {
		c.Channel = CanaleWebhook
	}
	c.URL = strings.TrimSpace(c.URL)
	c.URLEnv = strings.TrimSpace(c.URLEnv)
	c.RoutingKeyEnv = strings.TrimSpace(c.RoutingKeyEnv)
	c.SMTPHost = strings.TrimSpace(c.SMTPHost)
	c.SMTPUser = strings.TrimSpace(c.SMTPUser)
	c.SMTPPasswordEnv = strings.TrimSpace(c.SMTPPasswordEnv)
	c.From = strings.TrimSpace(c.From)
	c.TLS = strings.ToLower(strings.TrimSpace(c.TLS))
	if c.TLS == "" {
		c.TLS = TLSStartTLS
	}
	if c.SMTPPort == 0 {
		c.SMTPPort = defaultPortaSMTP
	}
	if c.TimeoutMs == 0 {
		c.TimeoutMs = defaultTimeoutMs
	}
	if c.ReminderBeforeMinutes == 0 {
		c.ReminderBeforeMinutes = defaultAnticipoMinuti
	}
	puliti := c.To[:0:0]
	for _, d := range c.To {
		if d = strings.TrimSpace(d); d != "" {
			puliti = append(puliti, d)
		}
	}
	c.To = puliti
}

// Valida controlla la config e la normalizza. Gli errori NON sono avvolti in
// ErrValidazione qui: lo fa chi la salva, così la validazione resta
// riusabile. Una config spenta si valida comunque: così non si salva una
// destinazione sbagliata «tanto è spenta».
func (c *Config) Valida() error {
	c.Normalizza()
	switch c.Channel {
	case CanaleWebhook, CanaleSlack, CanaleTeams:
		if err := c.validaWebhookLike(); err != nil {
			return err
		}
	case CanalePagerDuty:
		if !consegna.NomeVariabileValido(c.RoutingKeyEnv) {
			return invalida("routing_key_env deve essere il nome della variabile d'ambiente con la routing key PagerDuty, non il suo valore")
		}
	case CanaleEmail:
		if err := c.validaEmail(); err != nil {
			return err
		}
	default:
		return invalida("canale %q sconosciuto: usa webhook, slack, teams, pagerduty o email", c.Channel)
	}
	if c.TimeoutMs < 0 || c.TimeoutMs > maxTimeoutMs {
		return invalida("timeout_ms fuori dai limiti (0-%d)", maxTimeoutMs)
	}
	if c.ReminderBeforeMinutes < 0 || c.ReminderBeforeMinutes > maxAnticipoMinuti {
		return invalida("reminder_before_minutes fuori dai limiti (1-%d)", maxAnticipoMinuti)
	}
	return nil
}

// validaWebhookLike controlla la destinazione di webhook/slack/teams.
func (c *Config) validaWebhookLike() error {
	if c.URLEnv != "" {
		if !consegna.NomeVariabileValido(c.URLEnv) {
			return invalida("url_env deve essere il nome di una variabile d'ambiente, non il suo valore")
		}
		return nil
	}
	// Senza url_env: per Slack e Teams la URL è il segreto e non va in chiaro.
	if c.Channel == CanaleSlack || c.Channel == CanaleTeams {
		return invalida("per %s la URL del webhook è un segreto: indicala con url_env (nome di una variabile d'ambiente)", c.Channel)
	}
	if c.URL == "" {
		return invalida("indica la destinazione: url_env (consigliato) oppure url")
	}
	if _, err := consegna.BaseURL("url", c.URL, false); err != nil {
		return invalida("%s", err.Error())
	}
	return nil
}

// validaEmail controlla i campi dell'email.
func (c *Config) validaEmail() error {
	if c.SMTPHost == "" {
		return invalida("smtp_host mancante")
	}
	if c.From == "" {
		return invalida("from mancante")
	}
	if len(c.To) == 0 {
		return invalida("nessun destinatario: valorizza to")
	}
	if len(c.To) > maxDestinatari {
		return invalida("troppi destinatari (massimo %d)", maxDestinatari)
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		return invalida("smtp_port non valida")
	}
	switch c.TLS {
	case TLSStartTLS, TLSImplicito:
	case TLSNessuno:
		if !c.AllowInsecure {
			return invalida("tls=none invia (e autentica) in chiaro: se è davvero ciò che vuoi imposta allow_insecure")
		}
	default:
		return invalida("tls %q sconosciuto: usa starttls, implicit o none", c.TLS)
	}
	if c.SMTPPasswordEnv != "" && !consegna.NomeVariabileValido(c.SMTPPasswordEnv) {
		return invalida("smtp_password_env deve essere il nome di una variabile d'ambiente, non il suo valore")
	}
	return nil
}
