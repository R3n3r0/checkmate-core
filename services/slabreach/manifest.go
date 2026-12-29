package slabreach

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo non è un plugin installato: gira nell'host perché legge lo storico
// dei finding nel database, che un plugin isolato non vede (riceve solo i
// dati dei nodi a monte). Ha il runtime "builtin" come il nodo agente
// (agent.RuntimeBuiltin): nessun plugin installato può averlo, quindi l'ID
// non collide.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "sla-breaches"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte di uscita.
const (
	PortResult = "result"
)

// Limiti della config.
const (
	DefaultMaxFindings = 500
	MaxFindings        = 5000
)

const configSchema = `{
  "type":"object",
  "properties":{
    "min_severity":{"type":"string","enum":["info","low","medium","high","critical"],"title":"Gravità minima","description":"Solo i finding in ritardo da questa gravità in su. Vuoto = tutti"},
    "workflow_id":{"type":"integer","title":"Solo il workflow","minimum":0,"description":"ID del workflow i cui finding controllare. 0 o vuoto = tutti i workflow"},
    "kind":{"type":"string","title":"Solo il kind","description":"Es. cve, tls-certificate. Vuoto = tutti"},
    "host":{"type":"string","title":"Solo l'host","description":"Host esatto, come nella pagina Finding. Vuoto = tutti"},
    "max_findings":{"type":"integer","title":"Massimo finding","default":500,"minimum":1,"maximum":5000,"description":"Oltre, il nodo non emette findings (i ritardi già aperti restano aperti) e lo dice nel riepilogo"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryDiff,
		Description:  "Nodo integrato nell'host: legge dallo storico i finding aperti oltre la scadenza della politica SLA (Impostazioni → Scadenze SLA) e li emette come finding sla-breach, uno per finding in ritardo. Con un trigger cron e notify avvisa quando una correzione è in ritardo.",
		ConfigSchema: json.RawMessage(configSchema),
		Outputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding sla-breach per finding aperto oltre la scadenza; la key è l'impronta del finding d'origine"},
			{Name: PortResult, Type: "slasummary", Description: "Riepilogo: quanti in ritardo, per gravità, politica in uso"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"asset", "severity", "title", "owner", "first_seen", "due_at", "days_overdue"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Avviso giornaliero delle correzioni in ritardo",
				Description: "Con un trigger cron ogni mattina il nodo legge i finding high e critical aperti oltre la scadenza e notify manda il riepilogo. Un ritardo resta aperto finché il finding d'origine non si risolve o la politica non gli concede più tempo.",
				Config:      json.RawMessage(`{"min_severity":"high"}`),
				Chain:       []string{"sla-breaches", "notify"},
			},
			{
				Title:       "Ticket per le CVE scadute di un workflow",
				Description: "Solo i finding di kind cve del workflow 3: ogni CVE oltre la scadenza apre un issue Jira, senza doppioni perché l'impronta del finding sla-breach resta la stessa a ogni run.",
				Config:      json.RawMessage(`{"workflow_id":3,"kind":"cve","max_findings":200}`),
				Chain:       []string{"sla-breaches", "jira-ticket"},
			},
			{
				Title:       "Report settimanale dei ritardi",
				Description: "Tutti i finding in ritardo, filtrati dai rischi accettati con finding-filter, in un report Markdown inviato con notify.",
				Config:      json.RawMessage(`{"max_findings":1000}`),
				Chain:       []string{"sla-breaches", "finding-filter", "markdown-report", "notify"},
			},
		},
		// reads:all-data: legge dallo storico i finding aperti di tutti i
		// workflow.
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
