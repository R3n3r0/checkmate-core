package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/settings"
)

// Limiti della config. I default sono pensati per un obiettivo come "valuta
// l'esposizione web di example.com" con quattro o cinque strumenti.
const (
	defaultMaxSteps     = 8
	tettoMaxSteps       = 25
	defaultMaxToolCalls = 10
	tettoMaxToolCalls   = 30
	defaultTimeout      = 5 * time.Minute
	tettoTimeout        = 10 * time.Minute
	maxObiettivo        = 4000
	maxStrumenti        = 20
)

// Categorie dei plugin che l'agente può usare come strumenti: quelli che
// osservano un bersaglio. Esclusi:
//   - llm: un LLM che chiama un LLM (o l'agente stesso) apre cicli e
//     moltiplica i costi senza aggiungere osservazioni;
//   - exploit: l'agente fa vulnerability assessment, non sfrutta nulla;
//   - alert: notifiche, ticket e invii al SIEM con argomenti scelti dal
//     modello sarebbero un canale di uscita per un prompt injection;
//   - transform, inventory, diff: lavorano sui dati in ingresso, che
//     l'agente non passa agli strumenti.
var categorieAmmesse = map[plugincontract.Category]bool{
	plugincontract.CategoryScan:        true,
	plugincontract.CategoryWebAppScan:  true,
	plugincontract.CategoryHealthcheck: true,
}

// Config è la config del nodo agente.
type Config struct {
	Objective    string          `json:"objective"`
	AllowedTools []string        `json:"allowed_tools"`
	Targets      json.RawMessage `json:"targets"`
	MaxSteps     int             `json:"max_steps"`
	MaxToolCalls int             `json:"max_tool_calls"`
	// TimeoutS è il tempo massimo dell'intero nodo, in secondi.
	TimeoutS int `json:"timeout_s"`
	// Provider è accettato solo vuoto o "openai", per i workflow salvati
	// quando c'era anche Anthropic.
	Provider string `json:"provider,omitempty"`
	// Model sostituisce, per questo nodo, il modello delle impostazioni.
	Model string `json:"model"`
}

// configValida è la config verificata, con i default applicati.
type configValida struct {
	Config
	perimetro *Perimetro
	timeout   time.Duration
	strumenti []strumentoValido
}

// strumentoValido è un plugin ammesso come strumento, con lo schema già
// convertito.
type strumentoValido struct {
	PluginID string
	Manifest plugincontract.Manifest
	Schema   map[string]any
	Props    []proprietaStrumento
}

// vociTargets legge targets come testo (una voce per riga, come la scrive la
// console) o come lista di stringhe.
func vociTargets(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return splitVoci(s), nil
	}
	var l []string
	if err := json.Unmarshal(raw, &l); err == nil {
		var out []string
		for _, v := range l {
			out = append(out, splitVoci(v)...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("targets deve essere un testo (una voce per riga) o una lista di stringhe")
}

// parseConfig decodifica la config e la verifica contro i plugin installati.
// manifestOf è il catalogo dei plugin (il registry, senza l'agente).
func parseConfig(raw json.RawMessage, manifestOf func(string) (plugincontract.Manifest, bool)) (*configValida, error) {
	var c Config
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("config non valida: %w", err)
		}
	}
	cv := &configValida{Config: c}

	c.Objective = strings.TrimSpace(c.Objective)
	if c.Objective == "" {
		return nil, fmt.Errorf("objective è obbligatorio: descrivi cosa deve valutare l'agente")
	}
	if len([]rune(c.Objective)) > maxObiettivo {
		return nil, fmt.Errorf("objective troppo lungo (al massimo %d caratteri)", maxObiettivo)
	}
	cv.Objective = c.Objective

	voci, err := vociTargets(c.Targets)
	if err != nil {
		return nil, err
	}
	if cv.perimetro, err = ParsePerimetro(voci); err != nil {
		return nil, err
	}

	switch {
	case c.MaxSteps == 0:
		cv.MaxSteps = defaultMaxSteps
	case c.MaxSteps < 1 || c.MaxSteps > tettoMaxSteps:
		return nil, fmt.Errorf("max_steps %d fuori scala (1-%d)", c.MaxSteps, tettoMaxSteps)
	}
	switch {
	case c.MaxToolCalls == 0:
		cv.MaxToolCalls = defaultMaxToolCalls
	case c.MaxToolCalls < 1 || c.MaxToolCalls > tettoMaxToolCalls:
		return nil, fmt.Errorf("max_tool_calls %d fuori scala (1-%d)", c.MaxToolCalls, tettoMaxToolCalls)
	}
	switch {
	case c.TimeoutS == 0:
		cv.timeout = defaultTimeout
	case c.TimeoutS < 1 || time.Duration(c.TimeoutS)*time.Second > tettoTimeout:
		return nil, fmt.Errorf("timeout_s %d fuori scala (1-%d)", c.TimeoutS, int(tettoTimeout/time.Second))
	default:
		cv.timeout = time.Duration(c.TimeoutS) * time.Second
	}
	// provider resta nella config solo per compatibilità con i workflow
	// salvati: l'agente usa solo endpoint OpenAI o compatibili.
	switch strings.ToLower(strings.TrimSpace(c.Provider)) {
	case "", ProviderOpenAI:
	case "anthropic":
		return nil, fmt.Errorf("provider \"anthropic\" non è più supportato dall'agente: usa un endpoint OpenAI o compatibile (Impostazioni → Modello LLM) e togli provider dalla config del nodo, o impostalo a \"openai\"")
	default:
		return nil, fmt.Errorf("provider %q non supportato: l'agente usa solo endpoint OpenAI o compatibili (provider \"openai\" o vuoto)", c.Provider)
	}
	cv.Model = strings.TrimSpace(c.Model)
	if err := settings.ValidaModello(cv.Model); err != nil {
		return nil, err
	}

	if len(c.AllowedTools) == 0 {
		return nil, fmt.Errorf("allowed_tools è obbligatorio: elenca gli ID dei plugin che l'agente può chiamare (es. tls-check@subprocess)")
	}
	if len(c.AllowedTools) > maxStrumenti {
		return nil, fmt.Errorf("allowed_tools: al massimo %d strumenti", maxStrumenti)
	}
	visti := map[string]bool{}
	for _, id := range c.AllowedTools {
		id = strings.TrimSpace(id)
		if visti[id] {
			continue
		}
		visti[id] = true
		s, err := strumentoAmmesso(id, manifestOf, cv.perimetro)
		if err != nil {
			return nil, err
		}
		cv.strumenti = append(cv.strumenti, s)
	}
	return cv, nil
}
