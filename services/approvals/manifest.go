package approvals

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo non è un plugin installato: gira nell'host perché apre una
// richiesta nel database, mette il run in attesa (stato WAITING, vedi
// services/flow/attesa.go) e lo fa proseguire quando arriva la decisione.
// Un plugin isolato non vede il database né sopravvive al run. Ha il runtime
// "builtin" come gli altri nodi dell'host: nessun plugin installato può
// averlo, quindi l'ID non collide.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "approval-gate"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte del nodo.
const (
	PortIn       = "in"
	PortPending  = "pending"
	PortApproved = "approved"
	PortRejected = "rejected"
	PortDecision = "decision"
)

const configSchema = `{
  "type":"object",
  "properties":{
    "title":{"type":"string","title":"Titolo","maxLength":200,"description":"Cosa si approva, es. «Apertura PR di correzione». Vuoto = «Approvazione richiesta»"},
    "message":{"type":"string","title":"Messaggio","maxLength":2000,"description":"Spiegazione per chi decide, nella notifica e nella pagina di approvazione"},
    "approver_role":{"type":"string","title":"Ruolo minimo","enum":["operator","admin"],"default":"operator","description":"Chi può decidere dalla console: operator (anche admin) o solo admin. Il ruolo viewer non decide mai"},
    "approvers":{"type":"array","title":"Approvatori","items":{"type":"string"},"maxItems":50,"description":"Email SSO ammesse a decidere, oltre al ruolo. Vuoto = chiunque abbia il ruolo. Con un elenco i token API non decidono, e i link firmati non sono ammessi"},
    "timeout_hours":{"type":"integer","title":"Scadenza (ore)","default":72,"minimum":1,"maximum":720,"description":"Oltre, la richiesta scade e vale on_timeout"},
    "on_timeout":{"type":"string","title":"Alla scadenza","enum":["reject","fail"],"default":"reject","description":"reject: esce su rejected come un rifiuto; fail: il nodo fallisce e il run è FAILED"},
    "signed_links":{"type":"boolean","title":"Link firmati","default":false,"description":"La richiesta porta due link (approva, rifiuta) firmati HMAC, monouso e con scadenza, che decidono senza login: per l'email a una persona precisa. Richiede CHECKMATE_PUBLIC_URL. Senza, la notifica porta il link alla pagina Approvazioni della console, dove si decide dopo l'accesso"}
  }
}`

// Manifest è il manifest del nodo, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryTransform,
		Description:  "Nodo integrato nell'host: mette il run in attesa finché una persona approva o rifiuta, dalla pagina Approvazioni o con un link firmato. La richiesta esce su pending (collegala a notify), la decisione su approved, rejected e decision.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: PortIn, Type: plugincontract.TypeAny, Description: "Ciò che si approva (es. il piano di remediation-pr in dry run): riassunto nella richiesta e passato così com'è su approved o rejected"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortPending, Type: "alert", Description: "La richiesta appena aperta, nella forma di alert: titolo, messaggio, scadenza e link (actions). Collegala a notify per avvisare su Slack, Teams o email"},
			{Name: PortApproved, Type: plugincontract.TypeAny, Description: "Dopo un'approvazione: il valore arrivato su in (o la decisione, se in non è collegato)"},
			{Name: PortRejected, Type: plugincontract.TypeAny, Description: "Dopo un rifiuto o la scadenza con on_timeout reject: il valore arrivato su in (o la decisione)"},
			{Name: PortDecision, Type: "approval", Description: "La decisione: esito, chi ha deciso, da dove, commento e ora"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Approvazione prima di aprire i ticket",
				Description: "Gli high e critical di kev-check passano da un'approvazione prima di diventare issue Jira: la richiesta arriva su Slack con il link alla pagina Approvazioni, e un operatore decide dopo l'accesso. Senza decisione in 24 ore la richiesta scade e i ticket non partono.",
				Config:      json.RawMessage(`{"title":"Apertura ticket per le CVE sfruttate","message":"Controlla l'elenco prima di aprire i ticket","timeout_hours":24}`),
				Chain:       []string{"nmap-scan", "kev-check", "approval-gate", "jira-ticket"},
			},
			{
				Title:       "Solo un amministratore indicato decide",
				Description: "La richiesta la può decidere solo chi è entrato con SSO con una delle email elencate e il ruolo admin; i token API non bastano. Il rifiuto esce su rejected, che notify trasforma in un avviso al team.",
				Config:      json.RawMessage(`{"title":"Invio del report al cliente","approver_role":"admin","approvers":["ciso@example.com","secops-lead@example.com"],"timeout_hours":72}`),
				Chain:       []string{"findings-report", "approval-gate", "notify"},
			},
			{
				Title:       "Link firmati per email",
				Description: "Chi riceve l'email decide con un clic, senza login: i due link (approva, rifiuta) sono firmati, valgono una volta sola e scadono con la richiesta. Serve CHECKMATE_PUBLIC_URL; chi inoltra l'email inoltra anche la decisione.",
				Config:      json.RawMessage(`{"title":"Pubblicazione delle evidenze","signed_links":true,"timeout_hours":48,"on_timeout":"fail"}`),
				Chain:       []string{"sla-breaches", "approval-gate", "notify"},
			},
		},
		// none: apre una richiesta nel database dell'host e aspetta. La notifica
		// la manda notify, a valle; la chiave dei link firmati è dell'host, non
		// un segreto della config.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

// Entry è la voce del nodo nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
