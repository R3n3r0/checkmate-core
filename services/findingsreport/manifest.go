package findingsreport

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo non è un plugin installato: gira nell'host perché legge lo stato
// attuale dei finding nel database, che un plugin isolato non vede, e usa lo
// stesso renderer del report scaricabile dalla console (services/report).
// Ha il runtime "builtin" come agent@builtin e sla-breaches@builtin.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "findings-report"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte di uscita.
const (
	PortReport     = "report"
	PortAlert      = "alert"
	PortHTML       = "html"
	PortAttachment = "attachment"
	PortResult     = "result"
)

// TypeAttachment è il tipo della porta dell'allegato, lo stesso dell'ingresso
// attachment di notify.
const TypeAttachment = "attachment"

// Limiti della config.
const (
	DefaultMaxFindings = 500
	// MaxFindings è il tetto del report (findings.MaxReportFindings).
	MaxFindings = 5000
	// DefaultCompareDays è il periodo del confronto: una settimana.
	DefaultCompareDays = 7
	MaxCompareDays     = 365
	MaxResolvedDays    = 365
	// DefaultMaxAttachmentBytes e MaxAttachmentBytes sono il tetto
	// dell'allegato e dell'HTML, in byte prima della codifica base64. Il
	// massimo è lo stesso che notify accetta per un allegato email.
	DefaultMaxAttachmentBytes = 5 << 20
	MaxAttachmentBytes        = 10 << 20
	// MaxFiltri è il massimo di workflow o di host nel filtro.
	MaxFiltri = 100
	// TopHosts e TopFindings sono le righe delle due classifiche del
	// riepilogo Markdown.
	TopHosts    = 5
	TopFindings = 10
)

// TriageAll nella config tiene i finding con qualunque triage.
const TriageAll = "all"

// Formati dell'allegato.
const (
	FormatPDF  = "pdf"
	FormatHTML = "html"
	FormatCSV  = "csv"
	FormatNone = "none"
)

const configSchema = `{
  "type":"object",
  "properties":{
    "title":{"type":"string","title":"Titolo","description":"Titolo del report e del messaggio. Vuoto = Report dei finding"},
    "workflow_ids":{"type":"array","title":"Solo i workflow","items":{"type":"integer","minimum":1},"description":"ID dei workflow i cui finding entrano nel report. Vuoto = tutti"},
    "hosts":{"type":"array","title":"Solo gli host","items":{"type":"string"},"description":"Host esatti, come nella pagina Finding; - per i finding senza host. Vuoto = tutti"},
    "kind":{"type":"string","title":"Solo il kind","description":"Es. cve, open-port. Vuoto = tutti"},
    "min_severity":{"type":"string","enum":["info","low","medium","high","critical"],"title":"Gravità minima","description":"Vuoto = tutte"},
    "tag":{"type":"string","title":"Tag dell'host","description":"Solo gli host con questo tag (pagina Asset)"},
    "owner":{"type":"string","title":"Proprietario dell'host","description":"Proprietario esatto; - per gli host senza"},
    "criticality":{"type":"string","enum":["low","medium","high","critical","-"],"title":"Criticità minima dell'host","description":"- per gli host senza criticità"},
    "overdue":{"type":"boolean","title":"Solo in ritardo sullo SLA","default":false},
    "triage":{"type":"string","enum":["active","all","suppressed","none","acknowledged","accepted_risk","false_positive","fixed_pending_verification"],"title":"Triage","default":"active","description":"active (default) esclude rischi accettati non scaduti e falsi positivi; all li tiene tutti; suppressed solo quelli; oppure uno stato"},
    "include_resolved_days":{"type":"integer","title":"Risolti degli ultimi giorni","default":0,"minimum":0,"maximum":365,"description":"Aggiunge al report i finding risolti negli ultimi N giorni. 0 = solo aperti"},
    "compare_days":{"type":"integer","title":"Periodo del confronto (giorni)","default":7,"minimum":1,"maximum":365,"description":"Il riepilogo confronta gli aperti con N giorni fa e conta i nuovi del periodo"},
    "max_findings":{"type":"integer","title":"Finding nel report","default":500,"minimum":1,"maximum":5000,"description":"Finding elencati nell'HTML e nel PDF, dal più grave; i totali contano tutto"},
    "attachment":{"type":"string","enum":["pdf","html","csv","none"],"title":"Allegato","default":"pdf"},
    "max_attachment_bytes":{"type":"integer","title":"Dimensione massima (byte)","default":5242880,"minimum":1024,"maximum":10485760,"description":"Oltre, l'allegato (o l'HTML) non viene emesso e il riepilogo lo dice"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryTransform,
		Description:  "Nodo integrato nell'host: compone dallo stato attuale dei finding il report (filtri per workflow, host, gravità, tag, proprietario e criticità) con riepilogo Markdown, HTML e allegato PDF. Con un trigger cron e notify(email) manda il report settimanale.",
		ConfigSchema: json.RawMessage(configSchema),
		Outputs: []plugincontract.Port{
			{Name: PortReport, Type: "report", Description: "Riepilogo Markdown: totali per gravità e confronto con N giorni fa, nuovi del periodo, ritardi SLA, host più esposti, i 10 finding più gravi"},
			{Name: PortAlert, Type: "alert", Description: "Lo stesso riepilogo come allarme (title, severity, summary) per l'ingresso alert di notify"},
			{Name: PortHTML, Type: "html", Description: "Il report completo in HTML, lo stesso della console; assente oltre max_attachment_bytes"},
			{Name: PortAttachment, Type: TypeAttachment, Description: "Il report come file: filename, content_type, base64, size. Assente con attachment none o oltre max_attachment_bytes"},
			{Name: PortResult, Type: "reportsummary", Description: "Conteggi del riepilogo, filtri in uso ed eventuali avvisi"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Report settimanale in PDF per email",
				Description: "Con un trigger cron il lunedì alle 8 il nodo compone il report dei finding aperti da medium in su; notify(email) lo manda con il riepilogo nel corpo e il PDF in allegato (porta attachment collegata all'ingresso attachment).",
				Config:      json.RawMessage(`{"title":"Report settimanale","min_severity":"medium","compare_days":7,"attachment":"pdf"}`),
				Chain:       []string{"findings-report", "notify"},
			},
			{
				Title:       "Riepilogo giornaliero su Slack degli host critici",
				Description: "Ogni mattina il riepilogo Markdown dei finding high e critical sugli host con criticità critical va su Slack con notify, senza allegato: Slack e Teams ricevono solo il testo.",
				Config:      json.RawMessage(`{"min_severity":"high","criticality":"critical","compare_days":1,"attachment":"none"}`),
				Chain:       []string{"findings-report", "notify"},
			},
			{
				Title:       "Report mensile di un team con i risolti",
				Description: "I finding degli host del team web, compresi quelli risolti negli ultimi 30 giorni, con il confronto sul mese: il CSV allegato si apre in un foglio di calcolo.",
				Config:      json.RawMessage(`{"title":"Team web, ultimo mese","owner":"team-web","include_resolved_days":30,"compare_days":30,"attachment":"csv"}`),
				Chain:       []string{"findings-report", "notify"},
			},
		},
		// reads:all-data: compone il report dai finding di tutti i workflow. Non
		// manda nulla da sé: lo fa notify, a valle.
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
