package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/xform"
)

func (portscan) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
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
	porte, err := ParsePorte(cfg.Porte)
	if err != nil {
		return plugincontract.Output{}, err
	}

	if err := verificaLimiti(cfg); err != nil {
		return plugincontract.Output{}, err
	}

	par := cfg.Parallelismo
	if par <= 0 {
		par = 64
	}
	if par > len(porte) {
		par = len(porte)
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}

	inizio := time.Now()
	aperte, risposte := scansiona(ctx, host, porte, par, timeout, cfg.Ritentativi)
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("scansione di %s interrotta: %w", host, err)
	}
	durata := time.Since(inizio)

	set := map[int]bool{}
	for _, p := range aperte {
		set[p] = true
	}
	chiuse := make([]int, 0, len(porte)-len(aperte))
	for _, p := range porte {
		if !set[p] {
			chiuse = append(chiuse, p)
		}
	}

	risultato := map[string]any{
		"host": host,
		"open": aperte,
		// open_csv e' la stessa informazione in forma di cella: e' quella che si
		// confronta con la colonna di un CSV di attesi, senza adattatori.
		"open_csv":    unisci(aperte),
		"closed":      chiuse,
		"scanned":     len(porte),
		"duration_ms": durata.Milliseconds(),
		// reachable dice se almeno una porta ha risposto, aperta o rifiutando
		// la connessione: senza risposte l'host era giù o filtrato.
		"reachable": risposte > 0,
	}

	righe := make([]map[string]any, 0, len(porte))
	for _, p := range porte {
		righe = append(righe, map[string]any{"port": p, "open": set[p]})
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})

	data := map[string]any{
		"result":     risultato,
		"open_ports": aperte,
	}
	// Una lista vuota vuol dire "ho controllato e non c'è nulla di aperto", e
	// l'host chiude i finding open-port del run precedente. Se nessuna porta
	// ha risposto, nemmeno con un rifiuto, l'host era irraggiungibile: il
	// controllo non è avvenuto e i finding non si emettono.
	if risposte > 0 {
		data[plugincontract.FindingsPort] = plugincontract.FindingsData(FindingPorte(host, aperte))
	}
	return plugincontract.Output{Data: data, Render: render}, nil
}

// verificaLimiti rifiuta i valori fuori scala invece di ridurli in silenzio:
// chi ha scritto concurrency=100000 deve sapere che non e' quello che ottiene.
func verificaLimiti(cfg config) error {
	if cfg.Parallelismo > maxParallelismo {
		return fmt.Errorf("concurrency %d oltre il massimo (%d)", cfg.Parallelismo, maxParallelismo)
	}
	if cfg.Ritentativi < 0 || cfg.Ritentativi > maxRitentativi {
		return fmt.Errorf("retries %d fuori scala (0-%d)", cfg.Ritentativi, maxRitentativi)
	}
	if cfg.TimeoutMs > maxTimeoutMs {
		return fmt.Errorf("timeout_ms %d oltre il massimo (%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	return nil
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
