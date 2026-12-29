package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// ConfigPlanner è la config del nodo planner.
type ConfigPlanner struct {
	// Objective è cosa deve pianificare l'operatore (testo fidato, come
	// l'objective del worker): la cornice dell'audit dentro l'ingaggio.
	Objective string `json:"objective"`
	// ReconTools sono i plugin che i worker ReAct potranno usare per la
	// ricognizione non distruttiva: stesse categorie ammesse del worker
	// (scan/webappscan/healthcheck), mai llm/exploit/alert (§5.2).
	ReconTools []string `json:"recon_tools"`
	// OffensiveTools sono i plugin delle azioni offensive candidate: ognuna
	// diventa un NODO del flow gated da approvazione, mai una tool-call.
	// Devono dichiarare intrusive, una porta RequiresApproval o la categoria
	// exploit.
	OffensiveTools []string `json:"offensive_tools"`
	// MaxTask è il tetto ai task del piano (budget, §5.6).
	MaxTask int `json:"max_task"`
	// Model sostituisce, per questo nodo, il modello delle impostazioni.
	Model string `json:"model"`
	// Provider resta solo per compatibilità (vuoto o "openai").
	Provider string `json:"provider,omitempty"`
}

// strumentoPianificabile è un plugin ammesso nel piano, con il manifest letto.
type strumentoPianificabile struct {
	ID        string
	Manifest  plugincontract.Manifest
	Offensivo bool
}

// configPlannerValida è la config verificata contro il catalogo.
type configPlannerValida struct {
	ConfigPlanner
	maxTask   int
	strumenti map[string]strumentoPianificabile
}

// parsePlannerConfig decodifica e verifica la config del planner contro i
// plugin installati (manifestOf, il registry senza i nodi built-in).
func parsePlannerConfig(raw json.RawMessage, manifestOf func(string) (plugincontract.Manifest, bool)) (*configPlannerValida, error) {
	var c ConfigPlanner
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("config non valida: %w", err)
		}
	}
	cv := &configPlannerValida{ConfigPlanner: c, strumenti: map[string]strumentoPianificabile{}}

	c.Objective = strings.TrimSpace(c.Objective)
	if c.Objective == "" {
		return nil, fmt.Errorf("objective è obbligatorio: descrivi cosa il planner deve pianificare dentro l'ingaggio")
	}
	if len([]rune(c.Objective)) > maxObiettivoPln {
		return nil, fmt.Errorf("objective troppo lungo (al massimo %d caratteri)", maxObiettivoPln)
	}
	cv.Objective = c.Objective

	switch strings.ToLower(strings.TrimSpace(c.Provider)) {
	case "", ProviderOpenAI:
	default:
		return nil, fmt.Errorf("provider %q non supportato: il planner usa solo endpoint OpenAI o compatibili (provider \"openai\" o vuoto)", c.Provider)
	}

	switch {
	case c.MaxTask == 0:
		cv.maxTask = defaultMaxTask
	case c.MaxTask < 1 || c.MaxTask > tettoMaxTask:
		return nil, fmt.Errorf("max_task %d fuori scala (1-%d)", c.MaxTask, tettoMaxTask)
	default:
		cv.maxTask = c.MaxTask
	}

	if len(c.ReconTools) == 0 && len(c.OffensiveTools) == 0 {
		return nil, fmt.Errorf("recon_tools o offensive_tools: elenca almeno un plugin che il piano può usare")
	}
	if len(c.ReconTools)+len(c.OffensiveTools) > maxStrumentiPln {
		return nil, fmt.Errorf("al massimo %d plugin fra recon_tools e offensive_tools", maxStrumentiPln)
	}
	for _, id := range c.ReconTools {
		s, err := strumentoRecon(strings.TrimSpace(id), manifestOf)
		if err != nil {
			return nil, err
		}
		cv.strumenti[s.ID] = s
	}
	for _, id := range c.OffensiveTools {
		s, err := strumentoOffensivo(strings.TrimSpace(id), manifestOf)
		if err != nil {
			return nil, err
		}
		// Un plugin non può stare in tutte e due le liste: la sua natura la
		// decide il catalogo una volta sola, non il task.
		if _, doppio := cv.strumenti[s.ID]; doppio {
			return nil, fmt.Errorf("%q è sia in recon_tools sia in offensive_tools: un plugin ha una sola natura", s.ID)
		}
		cv.strumenti[s.ID] = s
	}
	return cv, nil
}

// strumentoRecon verifica un ID di recon_tools: le stesse categorie ammesse del
// worker (niente llm/exploit/alert, §5.2), così un task di ricognizione non è
// mai un'azione offensiva mascherata.
func strumentoRecon(id string, manifestOf func(string) (plugincontract.Manifest, bool)) (strumentoPianificabile, error) {
	if id == "" || strings.ContainsAny(id, "*?") {
		return strumentoPianificabile{}, fmt.Errorf("recon_tools: %q non è un ID di plugin (niente caratteri jolly)", id)
	}
	if id == ID || id == IDPlanner {
		return strumentoPianificabile{}, fmt.Errorf("recon_tools: %q è un nodo built-in dell'orchestrazione, non uno strumento di ricognizione", id)
	}
	m, ok := manifestOf(id)
	if !ok {
		return strumentoPianificabile{}, fmt.Errorf("recon_tools: il plugin %q non è installato", id)
	}
	if m.Category == plugincontract.CategoryLLM {
		return strumentoPianificabile{}, fmt.Errorf("recon_tools: %q è un nodo llm; la ricognizione non chiama altri LLM", id)
	}
	if !categorieAmmesse[m.Category] {
		return strumentoPianificabile{}, fmt.Errorf("recon_tools: %q è di categoria %q; la ricognizione usa solo plugin scan, webappscan e healthcheck", id, m.Category)
	}
	return strumentoPianificabile{ID: id, Manifest: m, Offensivo: false}, nil
}

// strumentoOffensivo verifica un ID di offensive_tools: deve essere davvero
// un'azione offensiva (intrusive, una porta RequiresApproval o categoria
// exploit), così non si marca "da gated" qualcosa di benigno né il contrario.
func strumentoOffensivo(id string, manifestOf func(string) (plugincontract.Manifest, bool)) (strumentoPianificabile, error) {
	if id == "" || strings.ContainsAny(id, "*?") {
		return strumentoPianificabile{}, fmt.Errorf("offensive_tools: %q non è un ID di plugin (niente caratteri jolly)", id)
	}
	if id == ID || id == IDPlanner {
		return strumentoPianificabile{}, fmt.Errorf("offensive_tools: %q è un nodo built-in dell'orchestrazione, non un'azione offensiva", id)
	}
	m, ok := manifestOf(id)
	if !ok {
		return strumentoPianificabile{}, fmt.Errorf("offensive_tools: il plugin %q non è installato", id)
	}
	if !offensivo(m) {
		return strumentoPianificabile{}, fmt.Errorf("offensive_tools: %q non è un'azione offensiva (non dichiara intrusive, una porta che richiede approvazione né categoria exploit): non va gated e non appartiene qui", id)
	}
	return strumentoPianificabile{ID: id, Manifest: m, Offensivo: true}, nil
}

// offensivo dice se un plugin è un'azione offensiva da gated: dichiara
// l'effetto intrusive, una porta d'ingresso che richiede approvazione
// (plugincontract.Port.RequiresApproval), o la categoria exploit.
func offensivo(m plugincontract.Manifest) bool {
	if m.Category == plugincontract.CategoryExploit {
		return true
	}
	// intrusive deve essere DICHIARATO: HasEffect, senza effetti dichiarati,
	// torna il default prudente (intrusive vero) e marcherebbe offensivo anche
	// un plugin benigno. Qui serve l'intenzione esplicita.
	if m.EffectsDeclared() && m.HasEffect(plugincontract.EffectIntrusive) {
		return true
	}
	for _, in := range m.Inputs {
		if in.RequiresApproval {
			return true
		}
	}
	return false
}
