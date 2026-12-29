package findingevents

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo non è un plugin installato: gira nell'host perché deve sapere cosa
// il run ha appena registrato nello storico dei finding, che un plugin
// isolato non vede. Ha il runtime "builtin" come l'agente e sla-breaches:
// nessun plugin installato può averlo, quindi l'ID non collide.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "finding-events"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte. Nessuna si chiama findings: l'host ingerisce solo quella, e un
// nodo che riemettesse lì i finding risolti li riaprirebbe.
const (
	PortNew      = "new"
	PortResolved = "resolved"
	PortReopened = "reopened"
	PortChanged  = "changed"
	PortEvents   = "events"
	PortResult   = "result"
)

// Limiti della config.
const (
	DefaultMaxFindings = 500
	MaxFindings        = 5000
)

const configSchema = `{
  "type":"object",
  "properties":{
    "min_severity":{"type":"string","enum":["info","low","medium","high","critical"],"title":"Gravità minima","description":"Solo gli eventi dei finding da questa gravità in su (per resolved la gravità che il finding aveva). Vuoto = tutti"},
    "kind":{"type":"string","title":"Solo il kind","description":"Es. cve, open-port. Vuoto = tutti"},
    "host":{"type":"string","title":"Solo l'host","description":"Host esatto, come nella pagina Finding. Vuoto = tutti"},
    "ignore_evidence":{"type":"boolean","title":"Ignora i cambi delle sole evidenze","default":false,"description":"Se attivo, changed riporta solo i cambi di gravità o titolo (gli stessi che finiscono nella storia del finding)"},
    "max_findings":{"type":"integer","title":"Massimo eventi","default":500,"minimum":1,"maximum":5000,"description":"Oltre, si tengono i più gravi e il riepilogo lo dice"},
    "include_suppressed":{"type":"boolean","title":"Includi i soppressi dal triage","default":false,"description":"Se attivo, emette anche nuovi, riaperti e cambiati dei falsi positivi e dei rischi accettati non scaduti. I risolti passano sempre"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryDiff,
		Description:  "Nodo integrato nell'host: gira per ultimo, con i finding del run già registrati, ed emette quelli nuovi, risolti, riaperti e cambiati, con owner, tags e criticality dell'host. Con notify avvisa solo delle novità e chiude gli incidenti PagerDuty; con list-ops instrada per proprietario.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Facoltativo, per leggere il flusso sul canvas: il nodo riporta comunque gli eventi di tutti i nodi del run e parte quando il resto del run è finito"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortNew, Type: plugincontract.TypeFindings, Description: "Finding comparsi per la prima volta in questo run"},
			{Name: PortResolved, Type: plugincontract.TypeFindings, Description: "Finding risolti da questo run (il nodo che li produceva ha guardato e non li ha più visti)"},
			{Name: PortReopened, Type: plugincontract.TypeFindings, Description: "Finding risolti che questo run ha ritrovato"},
			{Name: PortChanged, Type: plugincontract.TypeFindings, Description: "Finding aperti con gravità, titolo o evidenze diversi; changes dice cosa, previous_severity la gravità di prima"},
			{Name: PortEvents, Type: plugincontract.TypeFindings, Description: "Tutti gli eventi insieme, ognuno col campo event (new, resolved, reopened, changed)"},
			{Name: PortResult, Type: "findingevents", Description: "Riepilogo: quanti eventi per tipo e per proprietario"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"event", "asset", "severity", "title", "owner"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Slack solo per le novità",
				Description: "Dopo la scansione notify riceve dalla porta new solo i finding comparsi in questo run, non tutti quelli ancora aperti: il canale non si riempie degli stessi avvisi a ogni giro. Un run senza novità non emette new e notify non parte.",
				Config:      json.RawMessage(`{"min_severity":"medium"}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "finding-events", "notify"},
			},
			{
				Title:       "Al team web solo i suoi finding",
				Description: "Gli host del team web hanno owner team-web nella pagina Asset: list-ops con where owner equals team-web tiene i loro eventi e notify li manda sul canale Slack del team. Un secondo ramo con un altro owner va a un altro canale.",
				Config:      json.RawMessage(`{"min_severity":"low"}`),
				Chain:       []string{"http-headers", "finding-events", "list-ops", "notify"},
			},
			{
				Title:       "Incidenti PagerDuty aperti e chiusi",
				Description: "La porta events va a notify con channel pagerduty: i nuovi e i riaperti aprono un incidente (trigger), i risolti lo chiudono (resolve) con la stessa dedup_key, l'impronta del finding.",
				Config:      json.RawMessage(`{"min_severity":"high"}`),
				Chain:       []string{"nmap-scan", "kev-check", "finding-events", "notify"},
			},
		},
		// none: confronta i finding del proprio run con lo storico dello stesso
		// workflow, senza rete né scritture fuori dall'host.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
