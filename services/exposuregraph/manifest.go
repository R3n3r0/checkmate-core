package exposuregraph

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/plugins/findingkit"
)

// Il nodo gira nell'host come sla-breaches@builtin: legge dal database i
// finding aperti di tutti i workflow, il loro triage, i metadati degli host
// (asset_meta) e le relazioni materializzate dei run, che un plugin isolato
// non vede.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "exposure-graph"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// KindPercorso è il kind dei finding del nodo: un percorso dall'internet a
// un crown jewel. La key è <impronta dell'entry point>/<impronta del
// bersaglio>.
const KindPercorso = findingkit.KindAttackPath

// Porte.
const (
	// Ingressi facoltativi: i finding e le relazioni del run corrente.
	PortFindings  = plugincontract.FindingsPort
	PortRelazioni = findingkit.PortaRelazioni
	// Uscite, oltre a findings.
	PortGraph  = "graph"
	PortPaths  = "paths"
	PortResult = "result"
)

// Limiti della config.
const (
	DefaultMaxDepth    = 4
	MaxDepth           = 6
	DefaultMaxPaths    = 100
	MaxPaths           = 1000
	DefaultMaxFindings = 20000
	MaxFindings        = 50000
	DefaultTimeout     = 30
	MaxTimeout         = 120
	// MaxVoci è il massimo di valori in ogni lista della config (kind, tag,
	// host, tipi di entità), MaxZone il massimo di zone e di CIDR per zona.
	MaxVoci   = 200
	MaxZone   = 50
	MaxCIDR   = 50
	MaxFiltri = 100
)

const configSchema = `{
  "type":"object",
  "properties":{
    "source":{"type":"string","enum":["both","history","run"],"default":"both","title":"Sorgente","description":"history: finding aperti e relazioni materializzate dal database; run: solo gli ingressi findings e relations; both: entrambi"},
    "workflow_ids":{"type":"array","title":"Solo i workflow","items":{"type":"integer","minimum":1},"description":"Perimetro dello storico: ID dei workflow i cui finding e relazioni entrano nel grafo. Vuoto = tutti"},
    "max_depth":{"type":"integer","title":"Passi massimi","default":4,"minimum":1,"maximum":6,"description":"Archi al massimo fra l'entry point e il bersaglio"},
    "max_paths":{"type":"integer","title":"Percorsi massimi","default":100,"minimum":1,"maximum":1000,"description":"Oltre, il nodo non emette findings (i percorsi già aperti restano aperti) e lo dice nel riepilogo"},
    "max_findings":{"type":"integer","title":"Finding dello storico","default":20000,"minimum":1,"maximum":50000,"description":"Tetto dei finding aperti letti dal database; oltre, findings non viene emessa"},
    "pivot_severity":{"type":"string","enum":["low","medium","high","critical"],"default":"high","title":"Gravità di una debolezza","description":"Un'entità si considera compromettibile se ha un finding aperto, non soppresso dal triage, da questa gravità in su"},
    "entry_kinds":{"type":"array","items":{"type":"string"},"title":"Kind che rendono un host esposto","description":"Un host con un finding aperto di questi kind è un entry point. Default: internet-exposure, shadow-asset, edge-exposure, cloud-exposure"},
    "entry_tags":{"type":"array","items":{"type":"string"},"title":"Tag degli host esposti","description":"Tag della pagina Asset che rendono un host un entry point. Default: internet-facing"},
    "entry_hosts":{"type":"array","items":{"type":"string"},"title":"Host esposti","description":"Host (o asset di un'entità) da trattare comunque come entry point"},
    "public_ips_are_entries":{"type":"boolean","default":true,"title":"IP pubblici esposti","description":"Un host che è un indirizzo IP pubblico (non privato, loopback o riservato) è un entry point"},
    "target_criticality":{"type":"string","enum":["low","medium","high","critical","none"],"default":"critical","title":"Criticità dei crown jewel","description":"Gli host con questa criticità (pagina Asset) o superiore sono bersagli; none = nessuno per criticità"},
    "target_tags":{"type":"array","items":{"type":"string"},"title":"Tag dei crown jewel","description":"Default: crown-jewel"},
    "target_hosts":{"type":"array","items":{"type":"string"},"title":"Crown jewel","description":"Host o etichette di entità da trattare comunque come bersagli"},
    "target_kinds":{"type":"array","items":{"type":"string"},"title":"Tipi di entità bersaglio","description":"Tipi delle entità delle relazioni che sono sempre bersagli, es. bucket, secret, database, role"},
    "zones":{"type":"string","format":"textarea","title":"Zone di rete","description":"Lista JSON di zone {name, cidrs}: segmenti piatti, da un host compromesso di una zona si raggiungono gli altri host della stessa zona. Es. [{\"name\":\"dmz\",\"cidrs\":[\"10.10.0.0/24\"]}]"},
    "expected_inputs":{"type":"integer","title":"Ingressi attesi","default":0,"minimum":0,"maximum":2,"description":"Con source run o both: sotto questo numero di ingressi arrivati (findings, relations) il nodo non emette findings"},
    "timeout_seconds":{"type":"integer","title":"Tempo massimo (s)","default":30,"minimum":1,"maximum":120,"description":"Oltre, la ricerca si ferma, il nodo non emette findings e lo dice nel riepilogo"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryTransform,
		Description:  "Nodo integrato nell'host: grafo asset → servizi → debolezze dai finding aperti di tutti i workflow (con triage e metadati degli asset), dalle relazioni materializzate e da quelle del run. Calcola i percorsi dall'internet ai crown jewel ed emette un finding attack-path per percorso e il grafo.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: PortFindings, Type: plugincontract.TypeFindings, Description: "Facoltativo: i finding del run corrente, per la modalità run o both"},
			{Name: PortRelazioni, Type: findingkit.TipoRelazioni, Description: "Facoltativo: le relazioni del run corrente (k8s-audit, cspm-check, api-surface)"},
		},
		Outputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding attack-path per coppia entry point → bersaglio; key <impronta entry>/<impronta bersaglio>, passi e debolezze in evidence"},
			{Name: PortGraph, Type: "graph", Description: "Il sottografo dei percorsi trovati (nodi ed archi), come lo disegna la console"},
			{Name: PortPaths, Type: "issues", Description: "Un elemento per percorso: entry point, bersaglio, gravità, passi e impronte delle debolezze"},
			{Name: PortResult, Type: "exposuresummary", Description: "Riepilogo: nodi, archi, entry point, bersagli, percorsi per gravità, sorgenti e avvisi"},
		},
		UI: plugincontract.ResultUI{Type: "graph"},
		Examples: []plugincontract.Example{
			{
				Title:       "Un ticket per ogni percorso verso i crown jewel",
				Description: "Con un trigger cron ogni notte il nodo ricostruisce il grafo dallo storico di tutti i workflow e dalle relazioni materializzate; finding-filter tiene i percorsi critical e jira-ticket apre un issue per percorso, senza doppioni perché la key resta la stessa finché il percorso esiste.",
				Config:      json.RawMessage(`{"source":"history","target_criticality":"high","max_paths":200}`),
				Chain:       []string{"exposure-graph", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Operazioni API senza autenticazione raggiungibili dall'internet",
				Description: "api-surface emette i finding api-exposure e le relazioni sito → API → operazioni sulle porte findings e relations; il nodo le unisce allo storico e segnala le operazioni senza autenticazione raggiungibili da un host esposto, con notify su Slack.",
				Config:      json.RawMessage(`{"source":"both","pivot_severity":"medium","target_kinds":["operation"],"expected_inputs":2,"max_depth":3}`),
				Chain:       []string{"api-surface", "exposure-graph", "notify"},
			},
			{
				Title:       "Movimento laterale nella DMZ, spiegato da un LLM",
				Description: "Gli host pubblici della DMZ con debolezze high raggiungono gli altri host della stessa zona: i percorsi verso gli host con tag crown-jewel passano a llm-triage, che li spiega, e notify li manda per email.",
				Config:      json.RawMessage(`{"source":"history","pivot_severity":"high","zones":"[{\"name\":\"dmz\",\"cidrs\":[\"10.10.0.0/24\"]}]","target_tags":["crown-jewel"]}`),
				Chain:       []string{"exposure-graph", "llm-triage", "notify"},
			},
		},
		// reads:all-data: finding aperti, triage, metadati degli asset e
		// relazioni di tutti i workflow.
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
