package assetmetasync

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo non è un plugin installato: gira nell'host perché scrive nella
// tabella dei metadati degli host (asset_meta), che un plugin isolato non
// vede e non deve poter toccare. Ha il runtime "builtin" come gli altri nodi
// integrati: nessun plugin installato può averlo, quindi l'ID non collide.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "asset-meta-sync"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte.
const (
	PortRows    = "rows"
	PortResult  = "result"
	PortChanges = "changes"
)

// Campi dei metadati che il nodo può scrivere: le note restano della
// console.
const (
	CampoOwner       = "owner"
	CampoTags        = "tags"
	CampoCriticality = "criticality"
)

// Limiti della config.
const (
	DefaultMaxRows    = 1000
	MaxRows           = 5000
	DefaultMaxChanges = 200
	MaxChanges        = 5000
	maxMappa          = 50
)

const configSchema = `{
  "type":"object",
  "properties":{
    "fields":{"type":"array","items":{"type":"string","enum":["owner","tags","criticality"]},"title":"Campi da scrivere","description":"Obbligatorio: solo questi campi dei metadati vengono toccati, es. owner, criticality. Le note restano della console"},
    "host_field":{"type":"string","title":"Campo dell'host","default":"host","description":"Nome del campo della riga con l'host (IP, nome, rete CIDR o URL); con il punto per un campo annidato, es. ci.ip. Vuoto = host, poi asset, poi ip"},
    "owner_field":{"type":"string","title":"Campo del proprietario","default":"owner"},
    "tags_field":{"type":"string","title":"Campo dei tag","default":"tags","description":"Una lista o un testo separato da virgole"},
    "criticality_field":{"type":"string","title":"Campo della criticità","default":"criticality"},
    "criticality_map":{"type":"object","title":"Traduzione della criticità","description":"Valore della sorgente → low, medium, high o critical, es. {\"1 - alta\":\"critical\",\"2\":\"high\"}. I valori già validi passano così come sono"},
    "tags_mode":{"type":"string","title":"Tag","enum":["merge","replace"],"default":"merge","description":"merge aggiunge i tag della riga a quelli che l'host ha già; replace li sostituisce"},
    "clear_empty":{"type":"boolean","title":"Un valore vuoto cancella","default":false,"description":"Senza, un campo vuoto o assente nella riga lascia com'è il valore salvato"},
    "create_missing":{"type":"boolean","title":"Crea gli host senza metadati","default":true},
    "confirm":{"type":"boolean","title":"Conferma gli host","default":false,"description":"La sorgente è un inventario (una CMDB): i suoi host diventano confermati e i trigger sugli asset li scansionano. Senza, gli host nuovi restano da confermare in console"},
    "dry_run":{"type":"boolean","title":"Prova senza scrivere","default":false,"description":"Calcola e mostra le modifiche (would_create, would_update) senza salvare nulla"},
    "max_rows":{"type":"integer","title":"Massimo righe","default":1000,"minimum":1,"maximum":5000,"description":"Oltre, il nodo fallisce senza scrivere"},
    "max_changes":{"type":"integer","title":"Massimo modifiche","default":200,"minimum":1,"maximum":5000,"description":"Oltre, il nodo fallisce senza scrivere: protegge da una sorgente sbagliata che riscriverebbe tutto"}
  },
  "required":["fields"]
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryInventory,
		Description:  "Nodo integrato nell'host: scrive proprietario, tag e criticità degli host della pagina Asset a partire dalle righe dei nodi a monte (un CSV, una CMDB letta con http). Tocca solo i campi elencati, ha una modalità di prova e registra ogni modifica nell'audit log.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: PortRows, Type: plugincontract.TypeAny, Required: true, Description: "Righe con l'host e i metadati: una lista di oggetti, la lista di liste di collect o un solo oggetto"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortResult, Type: "assetsync", Description: "Riepilogo: righe, host, creati, aggiornati, invariati, scartati, dry_run"},
			{Name: PortChanges, Type: plugincontract.TypeAny, Description: "Una voce per host modificato o riga scartata: azione, valori nuovi e precedenti, motivo"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"host", "action", "owner", "tags", "criticality", "reason"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Proprietari e criticità da un CSV, prima in prova",
				Description: "Un CSV esportato dalla CMDB con le colonne host, team e livello: collect raccoglie le righe e il nodo mostra cosa cambierebbe senza scrivere. Tolto dry_run, finding-events e sla-breaches portano il proprietario giusto.",
				Config:      json.RawMessage(`{"fields":["owner","criticality"],"owner_field":"team","criticality_field":"livello","criticality_map":{"1":"critical","2":"high","3":"medium","4":"low"},"dry_run":true}`),
				Chain:       []string{"csv", "collect", "asset-meta-sync"},
			},
			{
				Title:       "Tag d'ambiente da un'API di inventario",
				Description: "http legge l'inventario (il token sta in una variabile d'ambiente legata all'host dell'API), extract prende la lista dei server e il nodo sostituisce i tag di ogni host con quelli della sorgente; confirm conferma gli host, che l'inventario conosce. Al massimo 300 modifiche per run.",
				Config:      json.RawMessage(`{"fields":["tags"],"host_field":"ip","tags_field":"labels","tags_mode":"replace","max_changes":300,"confirm":true}`),
				Chain:       []string{"http", "extract", "asset-meta-sync"},
			},
			{
				Title:       "Solo aggiornamenti, nessun host nuovo",
				Description: "I campi annidati della sorgente si leggono con il punto (ci.fqdn); create_missing false aggiorna solo gli host che hanno già i loro metadati, e clear_empty cancella il proprietario quando la sorgente lo ha tolto.",
				Config:      json.RawMessage(`{"fields":["owner"],"host_field":"ci.fqdn","owner_field":"ci.support_group","create_missing":false,"clear_empty":true}`),
				Chain:       []string{"http", "extract", "asset-meta-sync"},
			},
		},
		// reads:all-data: legge e scrive i metadati degli host della pagina
		// Asset, che sono di tutti i team. Scrive dentro l'host, non fuori.
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
