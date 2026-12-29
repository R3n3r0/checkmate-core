// hello_scan è un plugin d'esempio: un semplice TCP connect-scan.
//
// Dimostra il punto chiave dell'architettura: UN SOLO file sorgente compila in
// DUE modi, senza cambiare una riga:
//
//	go build -buildmode=plugin -o hello_scan.so ./plugins/hello_scan   # runtime .so (in-process)
//	go build -o hello_scan          ./plugins/hello_scan               # runtime subprocess (isolato)
//
// Come .so, l'host usa la variabile esportata Plugin.
// Come eseguibile, main() avvia il loop stdio via serve.Serve(Plugin).
//
// REGOLA: in modalità subprocess stdout è riservato al protocollo. Loggare solo
// su stderr.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

// config è lo schema di configurazione del nodo. Il ConfigSchema nel manifest
// descrive questa stessa struttura in JSON Schema per la GUI.
type config struct {
	Host      string `json:"host"`
	Ports     []int  `json:"ports"`
	TimeoutMs int    `json:"timeout_ms"`
}

type helloScan struct{}

func (helloScan) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "hello-scan",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Plugin d'esempio per chi sviluppa plugin: prova una lista esplicita di porte TCP su un host e dice quali sono aperte. Gira sia come processo separato sia caricato nell'host (.so). Non richiede strumenti esterni e non emette finding: per le scansioni vere usa port-scan.",
		// net:public e net:private: si collega all'host della config o
		// dell'ingresso; intrusive: prova una lista di porte TCP.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		// RawNetwork: l'esempio si collega con net.DialTimeout, senza
		// netguard (resta senza dipendenze oltre al contratto). Un plugin
		// vero usa netguard.Dialer, come port-scan, e non lo dichiara.
		RawNetwork: true,
		ConfigSchema: json.RawMessage(`{
  "type": "object",
  "properties": {
    "host":       { "type": "string",  "title": "Host",        "description": "IP o hostname da scansionare" },
    "ports":      { "type": "array",   "title": "Porte",       "items": { "type": "integer" } },
    "timeout_ms": { "type": "integer", "title": "Timeout (ms)", "default": 800 }
  },
  "required": ["host", "ports"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: "host", Description: "Host bersaglio (opzionale se in config)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "open_ports", Type: "portlist", Description: "Porte risultate aperte"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"port", "open"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Primo workflow: porte aperte e riepilogo",
				Description: "Il flow più piccolo che passa un dato lungo un edge: hello-scan prova tre porte e manda open_ports a port-report, che ne scrive il riepilogo. La tabella mostra ogni porta con aperta sì/no.",
				Config:      json.RawMessage(`{"host":"192.0.2.40","ports":[22,80,443],"timeout_ms":800}`),
				Chain:       []string{"hello-scan", "port-report"},
			},
			{
				Title:       "Porte aperte confrontate con l'inventario",
				Description: "open_ports ha la stessa forma di quella di port-scan, quindi va anche a baseline-diff: l'allarme parte solo se le porte aperte differiscono da quelle attese nell'inventario importato.",
				Config:      json.RawMessage(`{"host":"192.0.2.40","ports":[22,80,443,3306,5432],"timeout_ms":1500}`),
				Chain:       []string{"import-inventory", "hello-scan", "baseline-diff", "alert", "notify"},
			},
		},
	}
}

func (helloScan) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	// L'host bersaglio può arrivare anche dai dati di un nodo a monte.
	if cfg.Host == "" {
		if v, ok := in.Data["host"].(string); ok {
			cfg.Host = v
		}
	}
	if cfg.Host == "" {
		return plugincontract.Output{}, fmt.Errorf("nessun host specificato (config.host o input.data.host)")
	}
	if len(cfg.Ports) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessuna porta specificata")
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}

	type portResult struct {
		Port int  `json:"port"`
		Open bool `json:"open"`
	}
	var rows []portResult
	var open []int
	for _, p := range cfg.Ports {
		select {
		case <-ctx.Done():
			return plugincontract.Output{}, ctx.Err()
		default:
		}
		addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", p))
		conn, err := net.DialTimeout("tcp", addr, timeout)
		isOpen := err == nil
		if conn != nil {
			_ = conn.Close()
		}
		rows = append(rows, portResult{Port: p, Open: isOpen})
		if isOpen {
			open = append(open, p)
		}
	}
	sort.Ints(open)

	render, _ := json.Marshal(map[string]any{"rows": rows})
	return plugincontract.Output{
		Data:   map[string]any{"open_ports": open},
		Render: render,
	}, nil
}

// Plugin è il simbolo esportato usato dal runtime .so (in-process).
var Plugin plugincontract.Plugin = helloScan{}

// main è usato dal runtime subprocess: avvia il loop stdio. Non viene eseguito
// quando il file è compilato come .so.
func main() {
	fmt.Fprintln(os.Stderr, "hello-scan: avviato in modalità subprocess")
	serve.Serve(Plugin)
}
