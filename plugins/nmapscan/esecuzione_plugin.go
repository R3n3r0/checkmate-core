package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/xform"
)

func (nmapscan) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	host, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	args, err := Argomenti(cfg, host)
	if err != nil {
		return plugincontract.Output{}, err
	}

	// Una scansione senza limite terrebbe occupato il nodo a tempo indefinito:
	// -p- su un host che filtra tutto puo' durare ore.
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout, stderr, errExec := eseguiNmap(ctx, args)
	if errors.Is(errExec, errOutputTroppoGrande) {
		return plugincontract.Output{}, errExec
	}
	if errExec != nil && len(stdout) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nmap non eseguito: %w — %s", errExec, primaRiga(stderr))
	}

	res, err := Interpreta(stdout)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("output di nmap non interpretabile: %w — %s", err, primaRiga(stderr))
	}
	// nmap puo' uscire con codice diverso da zero e produrre comunque un XML
	// valido (host giu', bersaglio non risolto): l'esito va riportato dentro il
	// risultato, non fatto esplodere — un host irraggiungibile e' una scoperta,
	// non un guasto del nodo.
	if errExec != nil {
		res["warning"] = primaRiga(stderr)
	}
	if res["host"] == "" {
		res["host"] = host
	}

	servizi, _ := res["services"].([]map[string]any)
	render, _ := json.Marshal(map[string]any{"rows": servizi})
	dati := map[string]any{
		"result":     res,
		"services":   servizi,
		"open_ports": res["open"],
	}
	// I finding si emettono solo se nmap ha visto l'host: un host giu' o non
	// risolto non dice che le porte si sono chiuse, e una lista vuota farebbe
	// credere all'host che i finding del run precedente siano tutti risolti.
	// Con piu' host i finding sono quelli di ogni host "up": un host assente
	// dall'XML o giu' non contribuisce. Basta un host visto perche' l'uscita ci
	// sia.
	var trovati []plugincontract.Finding
	visto := false
	hosts, _ := res["hosts"].([]map[string]any)
	for _, h := range hosts {
		if h["state"] != "up" {
			continue
		}
		visto = true
		asset, _ := h["host"].(string)
		if asset == "" {
			asset = host
		}
		sh, _ := h["services"].([]map[string]any)
		trovati = append(trovati, FindingPorte(asset, sh)...)
	}
	if visto {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(trovati)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func risolviHost(cfg config, dati map[string]any) (string, error) {
	if h := strings.TrimSpace(cfg.Host); h != "" {
		return h, nil
	}
	v, ok := xform.SoloValore(dati, "host")
	if !ok {
		return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.HostPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	h := strings.TrimSpace(xform.ToString(v))
	if h == "" {
		return "", fmt.Errorf("host vuoto nel dato in ingresso")
	}
	return h, nil
}

func primaRiga(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
