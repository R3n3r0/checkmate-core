package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Esito e' il risultato del controllo di un nome.
type Esito struct {
	Host     string
	Catena   []string
	Servizio string
	// Stato: "vulnerable", "dangling", "ok", "no-cname", "error".
	Stato   string
	Finding *plugincontract.Finding
	Nota    string
}

func (subtakeover) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	nomi, avvisi, err := raccogliNomi(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	server := cfg.Resolver
	if server == "" {
		server = nameserverDiSistema(percorsoResolvConf)
		if server == "" {
			return plugincontract.Output{}, fmt.Errorf("nessun resolver di sistema trovato: indica resolver")
		}
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %v", err)
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	completo := true
	if len(nomi) > cfg.MaxHosts {
		// I nomi oltre il limite non si guardano: con l'uscita findings l'host
		// ne chiuderebbe i finding aperti come se fossero corretti.
		avvisi = append(avvisi, fmt.Sprintf("%d nomi oltre max_hosts (%d) non controllati: i finding non vengono emessi", len(nomi)-cfg.MaxHosts, cfg.MaxHosts))
		nomi = nomi[:cfg.MaxHosts]
		completo = false
	}

	c := &controllore{
		risolutore: nuovoRisolutore(server, timeoutQuery),
		schema:     cfg.Scheme,
		http:       cfg.HTTPCheck == nil || *cfg.HTTPCheck,
	}
	esiti := c.controllaTutti(ctx, nomi, cfg.Concurrency)

	righe := make([]map[string]any, 0, len(esiti))
	elenco := make([]map[string]any, 0, len(esiti))
	findings := []plugincontract.Finding{}
	var errori []string
	vulnerabili := 0
	for _, e := range esiti {
		catena := e.Catena
		if catena == nil {
			catena = []string{}
		}
		riga := map[string]any{"host": e.Host, "cname": strings.Join(catena, " → "), "service": e.Servizio, "outcome": e.Stato, "severity": "", "detail": e.Nota}
		switch {
		case e.Stato == "error":
			completo = false
			errori = append(errori, e.Host+": "+e.Nota)
		case e.Finding != nil:
			findings = append(findings, *e.Finding)
			riga["severity"] = string(e.Finding.Severity)
			riga["detail"] = e.Finding.Title
			if e.Stato == "vulnerable" {
				vulnerabili++
			}
		}
		righe = append(righe, riga)
		elenco = append(elenco, map[string]any{"host": e.Host, "cname_chain": catena, "service": e.Servizio, "outcome": e.Stato})
	}
	res := map[string]any{
		"hosts": elenco, "checked": len(esiti), "vulnerable": vulnerabili,
		"findings": len(findings), "warnings": avvisi,
	}
	if len(errori) > 0 {
		res["errors"] = errori
		res["error"] = fmt.Sprintf("%d nomi senza risposta: i finding non vengono emessi", len(errori))
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})
	dati := map[string]any{"result": res}
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}
