package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
)

type opzioni struct {
	Host         string
	Porte        []int
	HTTP         map[int]bool
	Timeout      time.Duration
	Attesa       time.Duration
	Parallelismo int
}

func (bannergrab) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := bersaglio(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, durataMassima)
	defer cancel()

	esiti, err := Raccogli(ctx, o)
	if err != nil {
		return plugincontract.Output{}, err
	}
	righe := make([]map[string]any, 0, len(esiti))
	servizi := []map[string]any{}
	var fs []plugincontract.Finding
	connesso, soloChiuse := false, true
	for _, e := range esiti {
		righe = append(righe, e.riga())
		if e.Stato == "open" {
			connesso = true
		}
		if e.Stato != "closed" {
			soloChiuse = false
		}
		if e.Banner == "" {
			continue
		}
		servizi = append(servizi, e.servizio(o.Host))
		if f := e.finding(o.Host); f.Normalize() {
			fs = append(fs, f)
		}
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{
		"result": map[string]any{
			"host": o.Host, "scanned": len(o.Porte), "ports": righe, "services": servizi,
		},
		"services": servizi,
	}
	// Se nessuna porta ha accettato la connessione e non tutte l'hanno
	// rifiutata, l'host era probabilmente irraggiungibile: niente findings,
	// cosi' quelli aperti non vengono chiusi.
	if connesso || (soloChiuse && len(esiti) > 0) {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}
