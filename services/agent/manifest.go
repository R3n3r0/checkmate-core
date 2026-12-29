package agent

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Il nodo agente non è un plugin installato: gira nell'host, perché deve
// chiamare gli altri plugin e un plugin, isolato nel suo sandbox, non ha
// accesso al registry. Ha quindi un runtime suo, "builtin", che nessun
// plugin installato può avere (i runtime installabili sono so e subprocess):
// l'ID non può collidere con quello di un plugin.
const (
	RuntimeBuiltin pluginhost.Runtime = "builtin"
	Nome                              = "agent"
	ID                                = Nome + "@" + string(RuntimeBuiltin)
)

// Porte di uscita.
const (
	PortReport = "report"
	PortResult = "result"
	// PortAgentFindings riceve i finding quando l'agente non ha la copertura
	// completa: l'host non li prende in carico (vedi regolaProprieta).
	PortAgentFindings = "agent_findings"
)

const configSchema = `{
  "type":"object",
  "required":["objective","allowed_tools","targets"],
  "properties":{
    "objective":{"type":"string","format":"textarea","title":"Obiettivo","description":"Cosa deve valutare l'agente, es. valuta l'esposizione web di example.com"},
    "allowed_tools":{"type":"array","items":{"type":"string"},"title":"Strumenti ammessi","x-ui":"plugin-multiselect","x-ui-categories":["scan","webappscan","healthcheck"],"description":"Plugin installati che l'agente può chiamare. Obbligatorio, niente caratteri jolly: solo plugin scan, webappscan e healthcheck con un parametro di destinazione"},
    "targets":{"type":"string","format":"textarea","title":"Destinazioni autorizzate","placeholder":"example.com\n*.example.com\n203.0.113.0/24","description":"Una per riga: host o dominio esatto, *.dominio per i sottodomini, IP, rete CIDR (al massimo /16). Ogni chiamata a uno strumento verso altro viene rifiutata"},
    "max_steps":{"type":"integer","title":"Passi massimi del modello","default":8,"minimum":1,"maximum":25},
    "max_tool_calls":{"type":"integer","title":"Chiamate massime agli strumenti","default":10,"minimum":1,"maximum":30},
    "timeout_s":{"type":"integer","title":"Timeout complessivo (s)","default":300,"minimum":1,"maximum":600},
    "model":{"type":"string","title":"Modello","description":"Facoltativo: sostituisce per questo nodo il modello di Impostazioni → Modello LLM (agente). Endpoint e chiave restano quelli delle impostazioni"}
  }
}`

// Manifest è il manifest del nodo agente, come lo vede la console.
func Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         Nome,
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.CategoryLLM,
		Description:  "Agente basato su un modello linguistico: dato un obiettivo, come valutare l'esposizione web di un dominio, sceglie da sé quali dei plugin ammessi lanciare, solo verso le destinazioni autorizzate. Restituisce un report in italiano, i passi eseguiti e i finding. Il modello si imposta in Impostazioni.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: "data", Type: plugincontract.TypeAny, Description: "Contesto facoltativo dai nodi a monte: arriva al modello come dato non fidato"},
		},
		Outputs: []plugincontract.Port{
			{Name: PortReport, Type: "text", Description: "Sintesi in italiano scritta dal modello"},
			{Name: PortResult, Type: "agenttrace", Description: "Traccia: ogni passo con strumento, argomenti, durata, esito e uscita troncata"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding degli strumenti, solo se ogni strumento ammesso ha guardato ogni destinazione"},
			{Name: PortAgentFindings, Type: plugincontract.TypeFindings, Description: "Finding degli strumenti quando la copertura non è completa: l'host non li prende in carico"},
		},
		UI: plugincontract.ResultUI{Type: "agent"},
		Examples: []plugincontract.Example{
			{
				Title:       "Esposizione web di un dominio",
				Description: "Quattro strumenti su un'unica destinazione esatta: se l'agente li usa tutti su example.com la copertura è completa e i finding escono su findings, pronti per risk-score e remediation-advisor; il report va a notify.",
				Config:      json.RawMessage(`{"objective":"Valuta l'esposizione web di example.com: certificato e protocolli TLS, header di sicurezza, file e pannelli esposti, configurazione della posta. Indica i problemi in ordine di gravità.","allowed_tools":["tls-check@subprocess","http-headers@subprocess","http-exposure@subprocess","dns-mail@subprocess"],"targets":"example.com","max_steps":8,"max_tool_calls":10,"timeout_s":300}`),
				Chain:       []string{"agent", "risk-score", "remediation-advisor", "notify"},
			},
			{
				Title:       "Ricognizione di una rete di laboratorio",
				Description: "Una rete intera come destinazione: l'agente parte da port-scan e decide dove approfondire con ssh-audit e tls-check. Con una rete la copertura non è mai completa, quindi i finding escono su agent_findings: da collegare a markdown-report per leggerli.",
				Config:      json.RawMessage(`{"objective":"Individua i servizi esposti nella rete 192.0.2.0/24 e verifica la configurazione di SSH e TLS dove presenti. Non provare credenziali.","allowed_tools":["port-scan@subprocess","ssh-audit@subprocess","tls-check@subprocess"],"targets":"192.0.2.0/24","max_steps":15,"max_tool_calls":25,"timeout_s":600}`),
				Chain:       []string{"agent", "markdown-report", "notify"},
			},
			{
				Title:       "Controllo mirato della posta",
				Description: "Due destinazioni esatte e due strumenti: record DNS della posta per il dominio, configurazione SMTP per il server. Il modello si può cambiare per questo nodo con model.",
				Config:      json.RawMessage(`{"objective":"Verifica la sicurezza della posta di example.com: SPF, DMARC, MTA-STS e configurazione del server mail.example.com.","allowed_tools":["dns-mail@subprocess","smtp-check@subprocess"],"targets":"example.com\nmail.example.com","max_tool_calls":6,"model":"gpt-4o-mini"}`),
				Chain:       []string{"agent", "notify"},
			},
		},
		// net:public e net:private perché l'endpoint del modello lo sceglie
		// l'amministratore (anche un server interno) e gli strumenti vanno verso
		// le destinazioni della config, reti CIDR comprese; intrusive perché fra
		// gli strumenti ammessi ci sono scansioni di porte e scanner attivi;
		// secrets per la chiave del modello (impostazioni o OPENAI_API_KEY).
		// Ogni chiamata a uno strumento passa comunque dai controlli di quello
		// strumento.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive, plugincontract.EffectSecrets},
	}
}

// Entry è la voce del nodo agente nell'elenco dei plugin.
func Entry() pluginhost.Entry {
	return pluginhost.Entry{ID: ID, Name: Nome, Runtime: RuntimeBuiltin, Manifest: Manifest()}
}
