package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/xform"
)

// coppia e' una colonna da confrontare, con il nome che ha nelle due tabelle.
type coppia struct{ reale, atteso string }

func parseConfronti(spec []string) ([]coppia, error) {
	if len(spec) == 0 {
		return nil, fmt.Errorf("nessuna colonna da confrontare: valorizza compare")
	}
	out := make([]coppia, 0, len(spec))
	for _, s := range spec {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if r, a, trovato := strings.Cut(s, "="); trovato {
			r, a = strings.TrimSpace(r), strings.TrimSpace(a)
			if r == "" || a == "" {
				return nil, fmt.Errorf("confronto non valido: %q (atteso campo_reale=campo_atteso)", s)
			}
			out = append(out, coppia{reale: r, atteso: a})
			continue
		}
		out = append(out, coppia{reale: s, atteso: s})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nessuna colonna da confrontare: valorizza compare")
	}
	return out, nil
}

func (expect) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	chiave := strings.TrimSpace(cfg.Chiave)
	if chiave == "" {
		return plugincontract.Output{}, fmt.Errorf("colonna chiave mancante: valorizza key")
	}
	chiaveAttesi := strings.TrimSpace(cfg.ChiaveAttesi)
	if chiaveAttesi == "" {
		chiaveAttesi = chiave
	}
	confronti, err := parseConfronti(cfg.Confronta)
	if err != nil {
		return plugincontract.Output{}, err
	}
	insiemi := map[string]bool{}
	for _, c := range cfg.ComeInsieme {
		insiemi[strings.TrimSpace(c)] = true
	}

	reali, ok := in.Data["actual"]
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun risultato reale in ingresso sulla porta actual")
	}
	attesi, ok := in.Data["expected"]
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessuna tabella attesa in ingresso sulla porta expected")
	}

	indiceReali, err := indicizza(reali, chiave, cfg.SenzaMaiuscole)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("risultati reali: %w", err)
	}
	indiceAttesi, err := indicizza(attesi, chiaveAttesi, cfg.SenzaMaiuscole)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("tabella attesa: %w", err)
	}

	var righe []map[string]any
	var differenze []map[string]any

	// Ordine deterministico: due esecuzioni sullo stesso dato devono produrre
	// lo stesso report, altrimenti l'impronta dell'allarme cambia a ogni giro.
	for _, k := range ordinate(indiceAttesi) {
		atteso := indiceAttesi[k]
		reale, presente := indiceReali[k]
		if !presente {
			r := map[string]any{"key": k, "esito": "mancante", "campo": "", "atteso": "", "reale": ""}
			righe = append(righe, r)
			if !cfg.MancantiIgnorati {
				differenze = append(differenze, r)
			}
			continue
		}
		for _, c := range confronti {
			va, _ := xform.Lookup(atteso, c.atteso)
			vr, _ := xform.Lookup(reale, c.reale)
			uguali := confrontaValori(va, vr, insiemi[c.reale], cfg.SenzaMaiuscole)
			esito := "ok"
			if !uguali {
				esito = "diverso"
			}
			r := map[string]any{
				"key": k, "esito": esito, "campo": c.reale,
				"atteso": mostra(va), "reale": mostra(vr),
			}
			righe = append(righe, r)
			if !uguali {
				differenze = append(differenze, r)
			}
		}
	}

	for _, k := range ordinate(indiceReali) {
		if _, previsto := indiceAttesi[k]; previsto {
			continue
		}
		r := map[string]any{"key": k, "esito": "non previsto", "campo": "", "atteso": "", "reale": ""}
		righe = append(righe, r)
		if !cfg.ExtraIgnorati {
			differenze = append(differenze, r)
		}
	}

	report := map[string]any{
		"rows":        righe,
		"confrontate": len(indiceAttesi),
		"differenze":  len(differenze),
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})

	dati := map[string]any{"report": report}
	if len(differenze) > 0 {
		dati["drift"] = map[string]any{
			"summary":     riassunto(differenze),
			"differences": differenze,
			"count":       len(differenze),
		}
	} else {
		dati["ok"] = fmt.Sprintf("%d righe conformi", len(indiceAttesi))
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}
