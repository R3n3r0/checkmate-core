// notify consegna un allarme fuori dal sistema: webhook generico, Slack,
// Microsoft Teams, PagerDuty o email. E' il gemello di alert, che l'allarme lo costruisce e basta: qui si
// parla col mondo esterno, e tutto cio' che riguarda credenziali e trasporto
// sta confinato in un nodo solo.
//
// I segreti non si scrivono nella config del nodo — finirebbe in chiaro nel
// database e a schermo nella GUI. Si indica il NOME di una variabile
// d'ambiente (url_env, smtp_password_env) e il valore viene letto da li'.
//
// Webhook, Slack, Teams, PagerDuty e SMTP passano da netguard: la
// destinazione la sceglie chi scrive il workflow, e non deve poter essere un
// endpoint di metadata cloud.
package main

import (
	"context"
	"time"

	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Canale: webhook | slack | teams | pagerduty | email.
	Canale string `json:"channel"`

	// --- webhook / slack / teams (e url di pagerduty) ---
	URL string `json:"url"`
	// URLEnv e' il nome della variabile d'ambiente che contiene la URL. E' la
	// via consigliata per gli incoming webhook di Slack, che SONO il segreto.
	URLEnv  string            `json:"url_env"`
	Headers map[string]string `json:"headers"`

	// --- pagerduty ---
	// RoutingKeyEnv e' il nome della variabile con la routing key
	// (integration key) del servizio PagerDuty: e' il segreto che apre
	// incidenti, e non sta mai nella config.
	RoutingKeyEnv string `json:"routing_key_env"`

	// --- email ---
	Host          string   `json:"smtp_host"`
	Porta         int      `json:"smtp_port"`
	Utente        string   `json:"smtp_user"`
	PasswordEnv   string   `json:"smtp_password_env"`
	Da            string   `json:"from"`
	A             []string `json:"to"`
	Oggetto       string   `json:"subject"`
	TLS           string   `json:"tls"` // starttls (default) | implicit | none
	PermettiChiro bool     `json:"allow_insecure"`

	TimeoutMs int `json:"timeout_ms"`

	// --- finding (porta findings) ---
	// SogliaMinima vale solo per i finding: l'allarme sulla porta alert ha
	// gia' passato la soglia del nodo alert.
	SogliaMinima string `json:"min_severity"`
	// MaxVoci e' il numero di finding elencati nel messaggio.
	MaxVoci int `json:"max_items"`
	// SoloSeCe: senza finding sopra la soglia non si invia nulla.
	SoloSeCe *bool `json:"only_if_any"`
}

// allarme e' la forma prodotta dal nodo alert. Il nodo accetta anche altro (una
// stringa da template, un oggetto qualunque): in quel caso i campi mancanti
// vengono dedotti.
type allarme struct {
	Titolo   string `json:"title"`
	Severita string `json:"severity"`
	Sommario string `json:"summary"`
	Impronta string `json:"fingerprint"`
	Dettagli any    `json:"details"`
}

type notify struct{}

func conTimeout(ctx context.Context, cfg config) (context.Context, context.CancelFunc) {
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}

func main() { serve.Serve(notify{}) }
