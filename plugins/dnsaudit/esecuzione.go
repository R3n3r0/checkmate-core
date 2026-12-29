package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// opzioni e' la config validata, con i default applicati.
type opzioni struct {
	resolver      string
	controlli     map[string]bool
	sonda         string
	maxNS         int
	maxAXFR       int
	avviso        time.Duration
	timeoutQuery  time.Duration
	timeoutTotale time.Duration
}

func (dnsaudit) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	opz, err := validaConfig(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviDominio(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	dominio, err := NormalizzaDominio(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := sondaEstranea(opz.sonda, dominio); err != nil {
		// Con la sonda di default si ripiega sull'altra; una sonda scelta
		// dall'utente dentro il dominio e' un errore.
		if strings.TrimSpace(cfg.NomeSonda) != "" {
			return plugincontract.Output{}, err
		}
		opz.sonda = sondaRiserva
	}
	esplicito := opz.resolver != ""
	if !esplicito {
		opz.resolver = nameserverDiSistema(resolvConf)
		if opz.resolver == "" {
			return plugincontract.Output{}, fmt.Errorf("nessun resolver di sistema in %s: indicane uno in configurazione", resolvConf)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, opz.timeoutTotale)
	defer cancel()
	tRes, tNS := nuoviTrasporti(esplicito, opz.timeoutQuery)
	res, racc := Verifica(ctx, &audit{dominio: dominio, opz: opz, res: tRes, ns: tNS, ora: adesso()})
	if esplicito {
		res["resolver"] = opz.resolver
	}

	render, _ := json.Marshal(map[string]any{"rows": racc.righe})
	dati := map[string]any{"result": res}
	// Con una query fallita per un errore (timeout, SERVFAIL del resolver,
	// nessun nameserver raggiungibile) il quadro e' incompleto: l'uscita
	// findings resta muta, cosi' l'host non chiude finding ancora validi.
	if !racc.incompleto {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(racc.findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}
