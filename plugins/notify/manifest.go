package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (notify) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "notify",
		Version:     "0.4.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryAlert,
		Description: "Consegna via webhook, Slack, Microsoft Teams, PagerDuty o email i finding (collegali alla porta findings e scegli min_severity) o un allarme del nodo alert. I segreti si passano per nome di variabile d'ambiente.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "channel":{"type":"string","title":"Canale","enum":["webhook","slack","teams","pagerduty","email"],"default":"webhook"},
    "url":{"type":"string","title":"URL","description":"Per webhook/slack/teams. Per pagerduty solo per cambiare regione, e solo https su un host di pagerduty.com (es. https://events.eu.pagerduty.com/v2/enqueue): le altre sono rifiutate. Se e' un segreto usa invece url_env"},
    "url_env":{"type":"string","title":"URL da variabile d'ambiente","description":"Nome della variabile che contiene la URL, es. SLACK_WEBHOOK_URL o TEAMS_WEBHOOK_URL. Vince su url"},
    "routing_key_env":{"type":"string","title":"Routing key PagerDuty da variabile d'ambiente","description":"Solo per pagerduty: nome della variabile con la integration key del servizio (Events API v2), es. PAGERDUTY_ROUTING_KEY. Va elencata in PLUGIN_ENV_ALLOW"},
    "smtp_host":{"type":"string","title":"Host SMTP"},
    "smtp_port":{"type":"integer","title":"Porta SMTP","default":587},
    "smtp_user":{"type":"string","title":"Utente SMTP"},
    "smtp_password_env":{"type":"string","title":"Password da variabile d'ambiente","description":"Nome della variabile che contiene la password SMTP"},
    "from":{"type":"string","title":"Mittente"},
    "to":{"type":"array","title":"Destinatari","items":{"type":"string"}},
    "subject":{"type":"string","title":"Oggetto","description":"Vuoto = titolo dell'allarme"},
    "tls":{"type":"string","title":"TLS","enum":["starttls","implicit","none"],"default":"starttls"},
    "allow_insecure":{"type":"boolean","title":"Permetti invio in chiaro","default":false,"description":"Necessario per tls=none, o per una URL http con teams: le credenziali viaggerebbero non cifrate. Con pagerduty non vale: la url e' sempre https. Solo laboratorio"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":15000},
    "min_severity":{"type":"string","title":"Gravità minima dei finding","enum":["info","low","medium","high","critical"],"default":"info","description":"Solo per la porta findings: i finding meno gravi non compaiono nel messaggio"},
    "max_items":{"type":"integer","title":"Finding elencati","default":20,"minimum":1,"maximum":200,"description":"Oltre, il messaggio dice quanti ne restano. Con pagerduty e' il massimo di eventi (uno per finding)"},
    "only_if_any":{"type":"boolean","title":"Solo se c'è qualcosa","default":true,"description":"Solo per la porta findings: senza finding sopra la soglia non invia nulla"}
  },
  "required":["channel"]
}`),
		// Nessuna delle due porte e' obbligatoria per lo schema, ma ne serve
		// almeno una: lo controlla Execute.
		Inputs: []plugincontract.Port{
			{Name: "alert", Type: plugincontract.TypeAny, Description: "L'allarme da consegnare (dal nodo alert, o un testo qualunque)"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding da notificare, filtrati per min_severity: la via consigliata per avvisare sui risultati di una scansione"},
			{Name: PortaAllegato, Type: "attachment", Description: "Un file da allegare all'email (da findings-report, exec-brief, sbom-generate o evidence-pack): base64, filename, content_type. Solo PDF, HTML, CSV, JSON e ZIP fino a 10 MiB; gli altri canali lo ignorano"},
		},
		// Niente uscita findings: notify li consegna, non ne e' proprietario.
		Outputs: []plugincontract.Port{
			{Name: "sent", Type: "status", Description: "Esito della consegna (false se non c'era nulla da inviare)"},
			{Name: "channel", Type: "string", Description: "Canale usato"},
			{Name: "reason", Type: "string", Description: "Perché non si è inviato nulla, se sent è false"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		Examples: []plugincontract.Example{
			{
				Title:       "Avviso Slack sui finding gravi",
				Description: "Manda su Slack un messaggio solo quando ci sono finding high o critical, per esempio CVE sfruttate attivamente segnalate da kev-check. Se non c'è nulla sopra la soglia non parte niente.",
				Config:      json.RawMessage(`{"channel":"slack","url_env":"SLACK_WEBHOOK_URL","min_severity":"high","max_items":20}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "notify"},
			},
			{
				Title:       "Email col riepilogo dei controlli web",
				Description: "Invia per email il riepilogo dei problemi di certificati e header di sicurezza da medium in su. La password SMTP si legge dalla variabile d'ambiente indicata, da autorizzare in PLUGIN_ENV_ALLOW.",
				Config:      json.RawMessage(`{"channel":"email","smtp_host":"smtp.example.com","smtp_port":587,"smtp_user":"scanner@example.com","smtp_password_env":"SMTP_PASSWORD","from":"scanner@example.com","to":["security@example.com"],"subject":"Riepilogo controlli web","min_severity":"medium"}`),
				Chain:       []string{"tls-check", "http-headers", "notify"},
			},
			{
				Title:       "Report settimanale in PDF per email",
				Description: "Il riepilogo di findings-report (porta alert) diventa il corpo dell'email e il PDF (porta attachment) l'allegato. Con un trigger cron il lunedì mattina arriva il report dei finding aperti.",
				Config:      json.RawMessage(`{"channel":"email","smtp_host":"smtp.example.com","smtp_port":587,"smtp_user":"scanner@example.com","smtp_password_env":"SMTP_PASSWORD","from":"scanner@example.com","to":["security@example.com"],"subject":"Report settimanale dei finding"}`),
				Chain:       []string{"findings-report", "notify"},
			},
			{
				Title:       "Card Teams sui finding da medium in su",
				Description: "Posta in un canale Microsoft Teams una Adaptive Card con il riepilogo dei finding di certificati e header. La URL del webhook (Workflows o incoming webhook) è il segreto e sta in TEAMS_WEBHOOK_URL.",
				Config:      json.RawMessage(`{"channel":"teams","url_env":"TEAMS_WEBHOOK_URL","min_severity":"medium","max_items":15}`),
				Chain:       []string{"tls-check", "http-headers", "notify"},
			},
			{
				Title:       "Incidente PagerDuty per ogni CVE critica",
				Description: "Apre un incidente PagerDuty (Events API v2, solo trigger) per ogni finding critical: la dedup_key è l'impronta, quindi i run successivi non duplicano l'incidente ancora aperto. La routing key sta in PAGERDUTY_ROUTING_KEY.",
				Config:      json.RawMessage(`{"channel":"pagerduty","routing_key_env":"PAGERDUTY_ROUTING_KEY","min_severity":"critical","max_items":10}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "kev-check", "notify"},
			},
			{
				Title:       "Webhook verso un sistema interno",
				Description: "Manda tutti i finding, anche informativi, come JSON a un servizio interno (ticketing, automazione). L'indirizzo del webhook sta in una variabile d'ambiente, così non compare nel workflow.",
				Config:      json.RawMessage(`{"channel":"webhook","url_env":"NOTIFY_WEBHOOK_URL","min_severity":"info","only_if_any":true}`),
				Chain:       []string{"port-scan", "banner-grab", "notify"},
			},
			{
				Title:       "Incidenti PagerDuty aperti e chiusi da finding-events",
				Description: "Collegato alla porta events di finding-events: i finding nuovi e riaperti aprono un incidente (trigger), i risolti lo chiudono (resolve) con la stessa dedup_key, l'impronta. I resolve partono anche sotto min_severity.",
				Config:      json.RawMessage(`{"channel":"pagerduty","routing_key_env":"PAGERDUTY_ROUTING_KEY","min_severity":"high","max_items":50}`),
				Chain:       []string{"nmap-scan", "kev-check", "finding-events", "notify"},
			},
			{
				Title:       "Slack del team web: novità e chiusure",
				Description: "list-ops tiene gli eventi di finding-events con owner team-web e notify li manda sul canale del team: i nuovi con la gravità, i risolti con «risolto». Un run senza eventi del team non manda nulla.",
				Config:      json.RawMessage(`{"channel":"slack","url_env":"SLACK_TEAM_WEB_URL","min_severity":"low"}`),
				Chain:       []string{"http-headers", "finding-events", "list-ops", "notify"},
			},
		},
		// net:public e net:private: webhook, Slack, Teams, PagerDuty e il server
		// SMTP indicato in config, che può essere interno; writes:external perché
		// manda messaggi ed email; secrets per url_env, routing_key_env e
		// smtp_password_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectWritesExternal, plugincontract.EffectSecrets},
	}
}
