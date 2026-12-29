package agent

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Manifest del planner, come lo vede la console. Come l'agente è un nodo
// built-in (runtime "builtin"): gira nell'host, legge il catalogo dei plugin e
// interroga la policy, cose che un plugin isolato non può fare.

const configSchemaPlanner = `{
  "type":"object",
  "required":["objective"],
  "properties":{
    "objective":{"type":"string","format":"textarea","title":"Obiettivo","description":"Cosa il planner deve pianificare dentro l'ingaggio, es. valuta l'esposizione web e gli agenti MCP del perimetro"},
    "recon_tools":{"type":"array","items":{"type":"string"},"title":"Strumenti di ricognizione","x-ui":"plugin-multiselect","x-ui-categories":["scan","webappscan","healthcheck"],"description":"Plugin non distruttivi che i worker ReAct potranno usare: solo scan, webappscan e healthcheck"},
    "offensive_tools":{"type":"array","items":{"type":"string"},"title":"Azioni offensive","x-ui":"plugin-multiselect","description":"Plugin offensivi (intrusive o che richiedono approvazione): ognuno diventa un nodo del flow gated da approvazione, mai una tool-call"},
    "max_task":{"type":"integer","title":"Task massimi del piano","default":12,"minimum":1,"maximum":40},
    "model":{"type":"string","title":"Modello","description":"Facoltativo: sostituisce per questo nodo il modello di Impostazioni → Modello LLM. Endpoint e chiave restano quelli delle impostazioni"}
  }
}`

// ManifestPlanner è il manifest del nodo planner.
func ManifestPlanner() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         NomePlanner,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryLLM,
		Description:  "Planner ReWOO: dato l'ingaggio approvato del run, lo decompone UNA VOLTA in un piano di task. La ricognizione non distruttiva diventa worker ReAct (agent@builtin); le azioni offensive diventano nodi del flow da approvare, mai tool-call. Il piano è dati: l'esecuzione la fa l'engine, ri-validando perimetro e policy al lancio. Il modello si imposta in Impostazioni.",
		ConfigSchema: json.RawMessage(configSchemaPlanner),
		Inputs: []plugincontract.Port{
			{Name: "data", Type: plugincontract.TypeAny, Description: "Contesto facoltativo dai nodi a monte: arriva al modello come dato non fidato"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortPiano, Type: plugincontract.TypeAny, Description: "Piano decomposto: i task con tipo (recon/offensivo), strumento, bersaglio e anteprima della policy"},
			{Name: PortReportPlanner, Type: "text", Description: "Riepilogo testuale del piano"},
			{Name: PortTask, Type: plugincontract.TypeAny, Description: "Un task di RICOGNIZIONE alla volta (iterazione nativa dell'engine), da collegare al worker ReAct agent@builtin"},
			{Name: PortTaskOffensivo, Type: plugincontract.TypeAny, Description: "I task OFFENSIVI come lista, da collegare a nodi plugin gated / approval-gate: ogni azione offensiva è un nodo da approvare, mai una tool-call"},
		},
		UI: plugincontract.ResultUI{Type: "rewoo"},
		// Gli stessi effetti dell'agente: l'endpoint del modello lo sceglie
		// l'amministratore (anche interno); il planner non tocca i bersagli né
		// spedisce payload offensivi (quelli sono nodi a valle, gated), ma
		// dichiara gli effetti prudenti del nodo built-in che chiama un LLM.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectSecrets},
	}
}

// EntryPlanner è la voce del nodo planner nell'elenco dei plugin.
func EntryPlanner() pluginhost.Entry {
	return pluginhost.Entry{ID: IDPlanner, Name: NomePlanner, Runtime: RuntimeBuiltin, Manifest: ManifestPlanner()}
}
