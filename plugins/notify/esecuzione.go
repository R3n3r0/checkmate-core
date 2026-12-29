package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/xform"
)

func (notify) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	canale := strings.ToLower(strings.TrimSpace(cfg.Canale))
	if canale == "" {
		canale = "webhook"
	}
	switch canale {
	case "webhook", "slack", "teams", "pagerduty", "email":
	default:
		return plugincontract.Output{}, fmt.Errorf("canale %q sconosciuto: usa webhook, slack, teams, pagerduty o email", canale)
	}
	// La routing key si controlla subito, anche se poi non ci sara' nulla da
	// inviare: una config sbagliata deve emergere al primo run, non al primo
	// finding grave.
	if canale == "pagerduty" {
		if n := strings.TrimSpace(cfg.RoutingKeyEnv); n == "" || !consegna.NomeVariabileValido(n) {
			return plugincontract.Output{}, fmt.Errorf("routing_key_env deve essere il nome della variabile d'ambiente con la routing key PagerDuty")
		}
	}

	// L'allegato vale solo per l'email; negli altri canali si ignora e lo si
	// dice nell'esito. Un allegato non valido fa fallire il nodo: meglio
	// saperlo subito che ricevere un'email senza il report.
	var all *allegato
	nota := ""
	if v, ok := in.Data[PortaAllegato]; ok && v != nil {
		if canale == "email" {
			var err error
			if all, err = leggiAllegato(v); err != nil {
				return plugincontract.Output{}, err
			}
		} else {
			nota = " (allegato ignorato: solo il canale email porta file)"
		}
	}
	// Il resto dei dati senza l'allegato: un allegato da solo non è un
	// allarme da consegnare.
	dati := make(map[string]any, len(in.Data))
	for k, v := range in.Data {
		if k != PortaAllegato {
			dati[k] = v
		}
	}

	// Con un valore sulla porta findings il messaggio parla dei finding;
	// altrimenti si consegna l'allarme come sempre.
	if grezzi, ok := dati[plugincontract.FindingsPort]; ok && grezzi != nil {
		return eseguiFinding(ctx, cfg, canale, grezzi, dati["alert"], all, nota)
	}
	grezzo, ok := xform.SoloValore(dati, "alert")
	if !ok || grezzo == nil {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso: collega i finding di uno scanner alla porta findings, oppure un allarme alla porta alert")
	}
	a := normalizza(grezzo)

	ctx, cancel := conTimeout(ctx, cfg)
	defer cancel()

	var esito string
	var err error
	switch canale {
	case "webhook":
		esito, err = inviaHTTP(ctx, cfg, corpoWebhook(a))
	case "slack":
		esito, err = inviaHTTP(ctx, cfg, corpoSlack(a))
	case "teams":
		esito, err = inviaTeams(ctx, cfg, corpoTeams(a))
	case "pagerduty":
		esito, err = inviaPagerDuty(ctx, cfg, []eventoPD{eventoDaAllarme(a)})
	case "email":
		esito, err = inviaEmail(ctx, cfg, a, all)
	}
	if err != nil {
		return plugincontract.Output{}, err
	}

	testo := fmt.Sprintf("%s%s → %s", esito, nota, a.Sommario)
	render, _ := json.Marshal(map[string]any{"text": testo})
	return plugincontract.Output{
		Data:   map[string]any{"sent": true, "channel": canale},
		Render: render,
	}, nil
}

// eseguiFinding consegna il riepilogo dei finding. Un allarme arrivato insieme
// sulla porta alert diventa una riga di contesto in testa al messaggio.
func eseguiFinding(ctx context.Context, cfg config, canale string, grezzi, grezzoAllarme any, all *allegato, nota string) (plugincontract.Output, error) {
	soglia, max, soloSeCe, err := impostazioniFinding(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	r, err := costruisciRapporto(grezzi, soglia, max, canale == "pagerduty")
	if err != nil {
		return plugincontract.Output{}, err
	}
	if grezzoAllarme != nil {
		a := normalizza(grezzoAllarme)
		r.Contesto = &a
	}

	if r.Totale == 0 && soloSeCe {
		testo := fmt.Sprintf("%s (%s): niente inviato", motivoNessuno, notePiede(r))
		render, _ := json.Marshal(map[string]any{"text": testo})
		return plugincontract.Output{
			Data:   map[string]any{"sent": false, "channel": canale, "reason": motivoNessuno},
			Render: render,
		}, nil
	}

	ctx, cancel := conTimeout(ctx, cfg)
	defer cancel()

	var esito string
	switch canale {
	case "webhook":
		esito, err = inviaHTTP(ctx, cfg, corpoWebhookFinding(r))
	case "slack":
		esito, err = inviaHTTP(ctx, cfg, corpoSlackFinding(r))
	case "teams":
		esito, err = inviaTeams(ctx, cfg, corpoTeamsFinding(r))
	case "pagerduty":
		esito, err = inviaPagerDuty(ctx, cfg, eventiDaRapporto(r))
	case "email":
		esito, err = inviaEmail(ctx, cfg, allarmeDaRapporto(r), all)
	}
	if err != nil {
		return plugincontract.Output{}, err
	}
	testo := fmt.Sprintf("%s%s → %s", esito, nota, r.Sommario)
	render, _ := json.Marshal(map[string]any{"text": testo})
	return plugincontract.Output{
		Data:   map[string]any{"sent": true, "channel": canale},
		Render: render,
	}, nil
}

// normalizza accetta sia l'oggetto prodotto da alert sia un dato qualunque, e
// ne ricava sempre un allarme presentabile. Un nodo di notifica che pretende un
// formato solo costringerebbe a mettere un adattatore davanti ogni volta.
func normalizza(v any) allarme {
	if m, ok := v.(map[string]any); ok {
		if _, haTitolo := m["title"]; haTitolo {
			a := allarme{
				Titolo:   xform.ToString(m["title"]),
				Severita: xform.ToString(m["severity"]),
				Sommario: xform.ToString(m["summary"]),
				Impronta: xform.ToString(m["fingerprint"]),
				Dettagli: m["details"],
			}
			if a.Sommario == "" {
				a.Sommario = a.Titolo
			}
			if a.Severita == "" {
				a.Severita = "info"
			}
			return a
		}
	}
	s := xform.ToString(v)
	if s == "" {
		if b, err := json.Marshal(v); err == nil {
			s = string(b)
		}
	}
	return allarme{Titolo: "Allarme", Severita: "info", Sommario: s, Dettagli: v}
}
