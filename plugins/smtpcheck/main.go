// smtp-check interroga un server SMTP senza consegnare posta: legge il banner,
// chiede le estensioni con EHLO (STARTTLS, AUTH, SIZE, VRFY/EXPN), prova VRFY
// con un nome innocuo (postmaster), esegue STARTTLS se offerto e riporta
// versione TLS e scadenza del certificato.
//
// Il test di open relay parte solo con test_relay=true: MAIL FROM e RCPT TO
// verso un indirizzo esterno scelto dall'operatore, poi sempre RSET e QUIT.
// DATA non viene MAI inviato: nessun messaggio puo' partire.
//
// La connessione passa da netguard: niente endpoint di metadata ne' link-local.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type smtpcheck struct{}

func (smtpcheck) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "smtp-check",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla un server di posta SMTP senza inviare messaggi: banner, STARTTLS e scadenza del certificato, password accettate in chiaro, VRFY attivo e, se lo abiliti, un test di open relay che si ferma prima dell'invio. Non richiede strumenti esterni; emette finding smtp.",
		// Parla con il server SMTP della config o del nodo a monte, anche interno;
		// prova VRFY e, con test_relay, MAIL FROM e RCPT TO verso un indirizzo esterno.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "port":{"type":"integer","title":"Porta","default":25,"minimum":1,"maximum":65535},
    "helo_name":{"type":"string","title":"Nome EHLO","default":"checkmate.invalid","description":"Hostname presentato con EHLO. Per il test di relay conviene un nome reale"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":15000,"minimum":1,"maximum":120000},
    "test_relay":{"type":"boolean","title":"Test open relay","default":false,"description":"MAIL FROM e RCPT TO verso relay_to, poi RSET. Non invia mai DATA"},
    "relay_from":{"type":"string","title":"Mittente del test","description":"Obbligatorio con test_relay"},
    "relay_to":{"type":"string","title":"Destinatario del test","description":"Indirizzo esterno che controlli. Obbligatorio con test_relay"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da verificare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "smtpresult", Description: "Banner, estensioni, AUTH, VRFY, TLS, esito del test di relay"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding smtp: banner, starttls-missing, auth-cleartext, vrfy-enabled, open-relay"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "value", "severity"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Server di posta in ingresso, senza test di relay",
				Description: "Controllo periodico di un MX sulla porta 25: banner, STARTTLS con versione TLS e giorni alla scadenza del certificato, AUTH offerto in chiaro e VRFY. Nessun comando MAIL o RCPT viene mandato.",
				Config:      json.RawMessage(`{"host":"mail.example.com"}`),
				Chain:       []string{"smtp-check", "finding-filter", "notify"},
			},
			{
				Title:       "Porta submission 587 dei client di posta",
				Description: "Sulla porta usata dai client per spedire contano soprattutto STARTTLS e i meccanismi AUTH: se PLAIN o LOGIN sono offerti prima della cifratura il finding auth-cleartext è high.",
				Config:      json.RawMessage(`{"host":"smtp.example.com","port":587,"helo_name":"scanner.example.com"}`),
				Chain:       []string{"smtp-check", "risk-score", "markdown-report"},
			},
			{
				Title:       "Test di open relay verso una casella esterna",
				Description: "Manda MAIL FROM e RCPT TO verso relay_to, poi RSET: se il destinatario esterno è accettato il finding open-relay è critical. Il messaggio non parte mai. relay_to deve essere una casella esterna al server che controlli tu.",
				Config:      json.RawMessage(`{"host":"198.51.100.25","helo_name":"scanner.example.org","test_relay":true,"relay_from":"relay-test@example.com","relay_to":"relay-check@example.org"}`),
				Chain:       []string{"smtp-check", "markdown-report", "notify"},
			},
			{
				Title:       "Tutti gli MX di un dominio",
				Description: "dns-mail trova i record MX, split li manda uno alla volta e smtp-check legge il nome dal campo host di ciascuno; collect raccoglie i finding di tutti i server di posta per un report unico.",
				Config:      json.RawMessage(`{"host_path":"host"}`),
				Chain:       []string{"dns-mail", "split", "smtp-check", "collect", "markdown-report"},
			},
		},
	}
}

func main() { serve.Serve(smtpcheck{}) }
