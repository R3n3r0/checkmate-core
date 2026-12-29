package evidencepack

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo gira nell'host come findings-report@builtin: legge dal database
// lo storico dei finding, i rischi accettati, la politica SLA e i run, che
// un plugin isolato non vede, e firma il pacchetto con una chiave che non
// esce dall'host.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "evidence-pack"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte.
const (
	// PortCompliance è l'ingresso facoltativo: la porta report di
	// compliance-map del run corrente.
	PortCompliance = "compliance"
	PortAttachment = "attachment"
	PortReport     = "report"
	PortResult     = "result"
)

// TypeAttachment è il tipo della porta dell'allegato, lo stesso
// dell'ingresso attachment di notify.
const TypeAttachment = "attachment"

// Limiti della config.
const (
	DefaultPeriodDays = 90
	MaxPeriodDays     = 366
	// DefaultMaxFindings e MaxFindings sono il tetto delle righe dei CSV dei
	// finding (aperti, risolti, rischi accettati).
	DefaultMaxFindings = 5000
	MaxFindings        = 20000
	// DefaultMaxAttachmentBytes e MaxAttachmentBytes sono il tetto dello
	// ZIP; il massimo è quello che notify accetta per un allegato email.
	DefaultMaxAttachmentBytes = 5 << 20
	MaxAttachmentBytes        = 10 << 20
	// MaxEvidenceBytes è il tetto dell'evidenza di un finding nei CSV: 2 KiB,
	// come dice la scheda. Un pacchetto per l'audit viaggia per email e
	// resta in archivio: l'evidenza completa sta nella console.
	MaxEvidenceBytes = 2048
	// MaxFiltri è il massimo di workflow nel filtro.
	MaxFiltri = 100
)

// Framework supportati, con l'ID usato da compliance-map.
const (
	FrameworkISO  = "iso27001"
	FrameworkNIS2 = "nis2"
	FrameworkDORA = "dora"
	FrameworkPCI  = "pci"
)

const configSchema = `{
  "type":"object",
  "required":["framework"],
  "properties":{
    "framework":{"type":"string","enum":["iso27001","nis2","dora","pci"],"title":"Framework","description":"ISO/IEC 27001:2022, NIS2 art. 21, DORA art. 8-10 e 24-25, PCI DSS v4.0.1"},
    "period_days":{"type":"integer","title":"Periodo (giorni)","default":90,"minimum":1,"maximum":366,"description":"Storico, run, aderenza SLA e copertura degli ultimi N giorni"},
    "title":{"type":"string","title":"Titolo","description":"Vuoto = Pacchetto di evidenze <framework>"},
    "workflow_ids":{"type":"array","title":"Solo i workflow","items":{"type":"integer","minimum":1},"description":"Perimetro: ID dei workflow i cui finding e run entrano nel pacchetto. Vuoto = tutti"},
    "tag":{"type":"string","title":"Tag dell'host","description":"Perimetro: solo gli host con questo tag (pagina Asset), es. pci"},
    "max_findings":{"type":"integer","title":"Righe per CSV","default":5000,"minimum":1,"maximum":20000,"description":"Tetto delle righe dei CSV dei finding; i totali contano tutto"},
    "evidence_bytes":{"type":"integer","title":"Evidenza per finding (byte)","default":2048,"minimum":0,"maximum":2048,"description":"L'evidenza nei CSV si tronca a questa dimensione; 0 = nessuna evidenza"},
    "max_attachment_bytes":{"type":"integer","title":"Dimensione massima (byte)","default":5242880,"minimum":1024,"maximum":10485760,"description":"Oltre, il pacchetto non viene emesso e il riepilogo lo dice"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryTransform,
		Description:  "Nodo integrato nell'host: compone il pacchetto di evidenze per l'audit (ISO 27001, NIS2, DORA, PCI DSS), uno ZIP con PDF di sintesi, CSV dei controlli, storico, rischi accettati, aderenza SLA, run e copertura, e un manifest SHA-256 firmato ed25519. Supporto all'audit, non una certificazione.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: PortCompliance, Type: "report", Description: "Facoltativo: il report di compliance-map del run. Senza, lo stato dei controlli viene dai finding compliance aperti nello storico"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortAttachment, Type: TypeAttachment, Description: "Il pacchetto ZIP: filename, content_type, base64, size. Assente oltre max_attachment_bytes"},
			{Name: PortReport, Type: "report", Description: "Riepilogo Markdown: controlli messi in discussione, aderenza SLA, run e copertura del periodo, impronta del manifest"},
			{Name: PortResult, Type: "evidencesummary", Description: "Conteggi, periodo, SHA-256 del manifest e ID della chiave di firma"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Pacchetto NIS2 trimestrale al CISO",
				Description: "Con un trigger cron il primo giorno del trimestre il nodo compone il pacchetto NIS2 degli ultimi 90 giorni; notify(email) lo manda al CISO (destinatari decisi da chi amministra il workflow) con la porta attachment collegata all'ingresso attachment.",
				Config:      json.RawMessage(`{"framework":"nis2","period_days":90}`),
				Chain:       []string{"evidence-pack", "notify"},
			},
			{
				Title:       "DORA con la mappatura del run corrente",
				Description: "compliance-map mappa i finding degli scanner del run su DORA; il report entra nell'ingresso compliance e lo stato dei controlli art. 8-10 viene da lì, mentre art. 24-25 dai run del periodo.",
				Config:      json.RawMessage(`{"framework":"dora","period_days":90,"title":"Evidenze DORA, resilienza operativa"}`),
				Chain:       []string{"nmap-scan", "tls-check", "compliance-map", "evidence-pack", "notify"},
			},
			{
				Title:       "PCI DSS solo sugli host del CDE",
				Description: "Il perimetro sono gli host con il tag pci: scansioni trimestrali (11.3), vulnerabilità aperte e rischi accettati del perimetro, con l'evidenza ridotta a 1 KiB per finding.",
				Config:      json.RawMessage(`{"framework":"pci","period_days":92,"tag":"pci","evidence_bytes":1024}`),
				Chain:       []string{"evidence-pack", "notify"},
			},
		},
		// reads:all-data: finding, run, rischi accettati e copertura di tutti i
		// workflow. La chiave di firma è dell'host (settings.Cifratore), non un
		// segreto della config.
		Effects: []plugincontract.Effect{plugincontract.EffectReadsAllData},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
