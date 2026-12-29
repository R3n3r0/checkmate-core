package plugincontract

import "encoding/json"

// Example è un esempio d'uso di un plugin.
type Example struct {
	// Title è una riga, es. "Controllo settimanale del certificato".
	Title string `json:"title"`
	// Description spiega quando serve e cosa ci si aspetta di vedere.
	Description string `json:"description,omitempty"`
	// Config è la config del nodo per questo esempio, conforme a ConfigSchema.
	Config json.RawMessage `json:"config,omitempty"`
	// Chain è il workflow tipico in cui il nodo si usa, come elenco di nomi
	// di plugin nell'ordine: ["nmap-scan", "cve-lookup", "notify"].
	Chain []string `json:"chain,omitempty"`
}

// Limiti di Examples e Details: il manifest arriva da un plugin che può non
// essere fidato e finisce in ogni risposta di GET /api/plugins.
const (
	MaxExamples     = 10
	MaxExampleBytes = 8 << 10
	MaxDetailsBytes = 32 << 10
)
