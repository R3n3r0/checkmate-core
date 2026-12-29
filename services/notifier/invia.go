package notifier

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// tentativiHTTP è il numero di tentativi di un invio HTTP (backoff su
// 429/503 e sugli errori di connessione: vedi consegna.Chiamata).
const tentativiHTTP = 3

// endpointPagerDuty è l'endpoint dell'Events API v2. Non si personalizza qui:
// la notifica delle approvazioni non ha bisogno della regione EU.
const endpointPagerDuty = "https://events.pagerduty.com/v2/enqueue"

// inviaWebhookLike consegna a webhook, Slack o Teams. Ritorna la destinazione
// oscurata e l'errore (già senza URL né segreti).
func (n *Notifier) inviaWebhookLike(ctx context.Context, cfg Config, m messaggio) (string, error) {
	url, segreto, err := risolviURL(cfg)
	if err != nil {
		return "", err
	}
	dest := oscura(url)
	if err := validaSchema(cfg.Channel, url); err != nil {
		return dest, err
	}
	var corpo []byte
	switch cfg.Channel {
	case CanaleSlack:
		corpo = corpoSlack(m)
	case CanaleTeams:
		corpo = corpoTeams(m)
	default:
		corpo = corpoWebhook(m)
	}
	if err := postaJSON(ctx, url, corpo, segreto); err != nil {
		return dest, err
	}
	return dest, nil
}

// inviaPagerDuty apre un evento trigger. Idempotente: la dedup_key stabile
// evita i doppioni anche su un ritentativo.
func (n *Notifier) inviaPagerDuty(ctx context.Context, cfg Config, m messaggio) (string, error) {
	chiave, err := consegna.Segreto("routing_key_env", cfg.RoutingKeyEnv)
	if err != nil {
		return "", err
	}
	dest := oscura(endpointPagerDuty)
	hc, err := consegna.Client(consegna.OpzioniTLS{})
	if err != nil {
		return dest, err
	}
	corpo := corpoPagerDuty(m, chiave)
	ch := consegna.Chiamata{Client: hc, Tentativi: tentativiHTTP, MaxCorpo: maxCorpoRisposta, Idempotente: true, Segreti: []string{chiave}}
	r, err := ch.Esegui(ctx, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointPagerDuty, bytes.NewReader(corpo))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return dest, err
	}
	if !r.OK() {
		return dest, consegna.ErroreStatus("PagerDuty", r, chiave)
	}
	return dest, nil
}

// postaJSON manda corpo in POST a url e tratta un 3xx/4xx/5xx come errore.
func postaJSON(ctx context.Context, url string, corpo []byte, segreto string) error {
	hc, err := consegna.Client(consegna.OpzioniTLS{})
	if err != nil {
		return err
	}
	ch := consegna.Chiamata{Client: hc, Tentativi: tentativiHTTP, MaxCorpo: maxCorpoRisposta, Segreti: []string{segreto}}
	r, err := ch.Esegui(ctx, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(corpo))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return err
	}
	if !r.OK() {
		return consegna.ErroreStatus("consegna della notifica", r, segreto)
	}
	return nil
}

// risolviURL ritorna la URL di destinazione e il segreto da oscurare. Con
// url_env la URL arriva dalla variabile d'ambiente (ed È essa stessa il
// segreto per Slack e Teams); altrimenti dalla config in chiaro.
func risolviURL(cfg Config) (url, segreto string, err error) {
	if cfg.URLEnv != "" {
		v, err := consegna.Segreto("url_env", cfg.URLEnv)
		if err != nil {
			return "", "", err
		}
		return v, v, nil
	}
	if cfg.URL == "" {
		return "", "", fmt.Errorf("URL mancante: imposta url oppure url_env")
	}
	return cfg.URL, cfg.URL, nil
}

// validaSchema controlla lo schema della URL risolta. Per Slack e Teams la
// URL (o un suo parametro) è il segreto: serve https, così non viaggia in
// chiaro. Per il webhook generico, dove la URL non è di per sé un segreto, si
// ammette anche http (l'anti-SSRF resta a netguard, sull'IP risolto).
// L'errore non cita la URL.
func validaSchema(channel, url string) error {
	u, err := neturl.Parse(strings.TrimSpace(url))
	if err != nil || u.Host == "" {
		return fmt.Errorf("la URL di consegna non è valida")
	}
	scheme := strings.ToLower(u.Scheme)
	if channel == CanaleWebhook {
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("la URL di consegna deve usare http o https")
		}
		return nil
	}
	if scheme != "https" {
		return fmt.Errorf("la URL di consegna deve usare https: il messaggio viaggerebbe in chiaro")
	}
	return nil
}
