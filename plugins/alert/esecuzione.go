package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/xform"
)

func (alert) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	payload, ok := xform.SoloValore(in.Data, "drift")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso da cui costruire l'allarme")
	}

	sev, err := severita(cfg, payload)
	if err != nil {
		return plugincontract.Output{}, err
	}
	soglia := cfg.SogliaMinima
	if strings.TrimSpace(soglia) == "" {
		soglia = "info"
	}
	rSoglia, ok := rango(soglia)
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("soglia %q non valida: usa uno fra %s", cfg.SogliaMinima, strings.Join(livelli, ", "))
	}
	rSev, _ := rango(sev)

	titolo := strings.TrimSpace(cfg.Titolo)
	if titolo == "" {
		titolo = "Allarme"
	}

	// Sotto soglia non si emette: l'engine considera il ramo a valle non
	// attivato, quindi la notifica non parte proprio invece di partire e poi
	// scoprire di doversi zittire.
	if rSev < rSoglia {
		render, _ := json.Marshal(map[string]any{
			"severity": sev, "title": titolo,
			"text": fmt.Sprintf("sotto soglia (%s < %s): nessun allarme emesso", sev, soglia),
		})
		return plugincontract.Output{Data: map[string]any{"severity": sev}, Render: render}, nil
	}

	a := map[string]any{
		"title":       titolo,
		"severity":    sev,
		"summary":     sommario(cfg, payload, titolo, sev),
		"fingerprint": impronta(cfg, payload),
		"details":     payload,
	}
	render, _ := json.Marshal(map[string]any{
		"severity": sev,
		"title":    titolo,
		"text":     a["summary"],
	})
	return plugincontract.Output{
		Data:   map[string]any{"alert": a, "severity": sev},
		Render: render,
	}, nil
}
