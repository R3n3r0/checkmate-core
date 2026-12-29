package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func (smtpcheck) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	host, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	opz := opzioni{Host: host, Porta: cfg.Porta, Helo: cfg.HeloName, TestRelay: cfg.TestRelay, Da: cfg.RelayFrom, A: cfg.RelayTo}
	ris, err := Ispeziona(ctx, opz)
	if err != nil {
		return plugincontract.Output{}, err
	}
	righe, fs := Valuta(opz, ris)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{"result": ris.mappa(opz)}
	// Se il dialogo non e' arrivato in fondo (banner di rifiuto, EHLO e HELO
	// rifiutati, test di relay chiesto ma non concluso) i controlli non sono
	// stati fatti tutti: una lista, anche parziale, chiuderebbe finding ancora
	// veri. L'uscita findings resta muta.
	if ris.Completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

type opzioni struct {
	Host      string
	Porta     int
	Helo      string
	TestRelay bool
	Da, A     string
}
