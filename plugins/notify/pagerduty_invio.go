package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// urlEventiPD e' l'endpoint: quello di default, o url/url_env validata.
// Dalla url passa la routing key, quindi vale solo https verso un host di
// pagerduty.com (events.pagerduty.com, events.eu.pagerduty.com), sulla
// porta 443, senza credenziali ne' query; allow_insecure qui non vale.
func urlEventiPD(cfg config) (string, error) {
	u := urlPagerDuty
	if strings.TrimSpace(cfg.URL) != "" || strings.TrimSpace(cfg.URLEnv) != "" {
		grezza, err := risolviURL(cfg)
		if err != nil {
			return "", err
		}
		v, err := validaURLPD(grezza)
		if err != nil {
			return "", err
		}
		u = v
	}
	if endpointProvaPD != "" {
		return endpointProvaPD, nil
	}
	return u, nil
}

// validaURLPD controlla una url di PagerDuty e la ritorna normalizzata.
func validaURLPD(grezza string) (string, error) {
	u, err := consegna.BaseURL("url", grezza, false)
	if err != nil {
		return "", err
	}
	host := strings.ToLower(u.Hostname())
	if host != dominioPD && !strings.HasSuffix(host, "."+dominioPD) {
		return "", fmt.Errorf("url di pagerduty: l'host deve essere di %s, per esempio events.pagerduty.com o events.eu.pagerduty.com", dominioPD)
	}
	if p := u.Port(); p != "" && p != "443" {
		return "", fmt.Errorf("url di pagerduty: porta %s non ammessa, solo 443", p)
	}
	return u.String(), nil
}

// routingKey legge e controlla la routing key. Il valore non compare negli
// errori.
func routingKey(cfg config) (string, error) {
	k, err := consegna.Segreto("routing_key_env", cfg.RoutingKeyEnv)
	if err != nil {
		return "", err
	}
	if !chiaveRouting.MatchString(k) {
		return "", fmt.Errorf("la variabile %s non contiene una routing key PagerDuty valida (lettere e cifre, 20-64 caratteri)", strings.TrimSpace(cfg.RoutingKeyEnv))
	}
	return k, nil
}

// inviaPagerDuty manda gli eventi uno alla volta. Un trigger con la stessa
// dedup_key e' idempotente lato PagerDuty: si puo' ritentare su 429/5xx
// senza creare doppioni, e un run ripetuto dopo un errore a meta' non
// duplica gli incidenti gia' aperti. Lo stesso vale per un resolve: su un
// incidente gia' chiuso, o mai aperto, non fa nulla.
func inviaPagerDuty(ctx context.Context, cfg config, eventi []eventoPD) (string, error) {
	chiave, err := routingKey(cfg)
	if err != nil {
		return "", err
	}
	url, err := urlEventiPD(cfg)
	if err != nil {
		return "", err
	}
	hc, err := consegna.Client(consegna.OpzioniTLS{})
	if err != nil {
		return "", err
	}
	ch := consegna.Chiamata{Client: hc, Tentativi: tentativiPD, MaxCorpo: maxRispostaPD, Idempotente: true, Segreti: []string{chiave}}
	conteggi := map[string]int{}
	for i, ev := range eventi {
		azione := ev.Azione
		if azione == "" {
			azione = azioneTriggerPD
		}
		corpo, err := json.Marshal(struct {
			RoutingKey  string `json:"routing_key"`
			EventAction string `json:"event_action"`
			Client      string `json:"client"`
			eventoPD
		}{chiave, azione, "checkmate", ev})
		if err != nil {
			return "", fmt.Errorf("evento %d: %w", i+1, err)
		}
		r, err := ch.Esegui(ctx, func(ctx context.Context) (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(corpo))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			return req, nil
		})
		if err != nil {
			return "", fmt.Errorf("PagerDuty, evento %d di %d: %w", i+1, len(eventi), err)
		}
		if !r.OK() {
			return "", errorePD(fmt.Sprintf("PagerDuty, evento %d di %d", i+1, len(eventi)), r, chiave)
		}
		conteggi[azione]++
	}
	if conteggi[azioneResolvePD] == 0 {
		return fmt.Sprintf("%d eventi trigger consegnati a PagerDuty", len(eventi)), nil
	}
	return fmt.Sprintf("%d eventi consegnati a PagerDuty (%d trigger, %d resolve)",
		len(eventi), conteggi[azioneTriggerPD], conteggi[azioneResolvePD]), nil
}

// errorePD estrae message ed errors dalla risposta di errore di PagerDuty.
func errorePD(op string, r consegna.Risposta, chiave string) error {
	var e struct {
		Messaggio string   `json:"message"`
		Errori    []string `json:"errors"`
	}
	if json.Unmarshal(r.Corpo, &e) == nil && (e.Messaggio != "" || len(e.Errori) > 0) {
		r.Corpo = []byte(strings.Join(append([]string{e.Messaggio}, e.Errori...), "; "))
	}
	if r.Status == http.StatusBadRequest {
		op += " (evento rifiutato: controlla la routing key e il servizio)"
	}
	return consegna.ErroreStatus(op, r, chiave)
}
