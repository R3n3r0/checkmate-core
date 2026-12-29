// http esegue una chiamata HTTP: manda i dati del flow a un endpoint esterno
// (webhook, ticketing, chat) o ne interroga uno per portare dati dentro il flow.
//
// Le connessioni passano da netguard: niente endpoint di metadata cloud ne'
// link-local, nemmeno via redirect o DNS rebinding. Gli errori non riportano
// la URL per intero, che puo' contenere un token.
//
// Segreti: un token non si scrive nella config (resterebbe nel workflow, nei
// backup e nella risposta di GET /api/workflows), ma si indica per NOME di
// variabile d'ambiente (bearer_token_env, basic_password_env, secret_headers,
// secret_query), da elencare in PLUGIN_ENV_ALLOW. Ogni variabile va inoltre
// legata dall'operatore agli host a cui puo' essere mandata, in
// HTTP_SECRET_HOSTS ("CMDB_TOKEN@cmdb.example.com,DT_KEY@dt.example.com"):
// chi modifica un workflow sceglie la URL, e senza il legame potrebbe
// spedire il token a un server suo. Con un segreto la chiamata richiede
// https (salvo allow_insecure_http), non segue i redirect e toglie il valore
// da errori e risposta.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type httpcall struct{}

func (httpcall) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "http",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Fa una chiamata HTTP verso un servizio esterno: manda i dati del workflow a un webhook o legge dati da un'API, per esempio un inventario. I token si leggono da variabili d'ambiente legate dall'operatore agli host ammessi, mai dalla config. Indirizzi dei metadata cloud bloccati.",
		// net:public e net:private: la URL la sceglie la config; writes:external:
		// manda i dati a webhook e servizi esterni; secrets: bearer_token_env,
		// basic_password_env, secret_headers e secret_query.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectWritesExternal, plugincontract.EffectSecrets},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL"},
    "method":{"type":"string","title":"Metodo","enum":["GET","POST","PUT","PATCH","DELETE"],"default":"POST"},
    "headers":{"type":"object","title":"Header","description":"nome -> valore, es. {\"Accept\":\"application/json\"}. Il valore resta scritto nel workflow: niente segreti, per quelli c'è secret_headers"},
    "body":{"type":"string","format":"textarea","title":"Corpo","description":"Vuoto = invia il dato in ingresso come JSON"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":15000,"minimum":1,"maximum":120000},
    "fail_on_error_status":{"type":"boolean","title":"Fallisci su status >= 400","default":false},
    "bearer_token_env":{"type":"string","title":"Token Bearer da variabile d'ambiente","description":"Nome della variabile, es. CMDB_TOKEN: va in PLUGIN_ENV_ALLOW e legata all'host in HTTP_SECRET_HOSTS (CMDB_TOKEN@cmdb.example.com)"},
    "basic_user":{"type":"string","title":"Utente (Basic)"},
    "basic_password_env":{"type":"string","title":"Password Basic da variabile d'ambiente"},
    "secret_headers":{"type":"object","title":"Header segreti","description":"nome dell'header -> nome della variabile d'ambiente, es. {\"X-Api-Key\":\"DT_API_KEY\"}"},
    "secret_query":{"type":"object","title":"Parametri di query segreti","description":"parametro -> nome della variabile d'ambiente, es. {\"key\":\"SHODAN_KEY\"}"},
    "allow_insecure_http":{"type":"boolean","title":"Permetti http con un segreto (solo laboratorio)","default":false}
  },
  "required":["url"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "in", Type: plugincontract.TypeAny, Description: "Dato da inviare (opzionale)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "out", Type: plugincontract.TypeAny, Description: "Corpo della risposta (JSON se possibile)"},
			{Name: "status", Type: "number", Description: "Status HTTP"},
		},
		UI: plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Leggere gli host da una CMDB",
				Description: "GET su un'API interna che risponde {\"data\": {\"hosts\": [...]}}: extract prende la lista, split avvia una scansione per host. Con fail_on_error_status una risposta 4xx/5xx ferma il workflow invece di passare avanti un errore.",
				Config:      json.RawMessage(`{"url":"https://cmdb.example.com/api/hosts?env=prod","method":"GET","headers":{"Accept":"application/json"},"fail_on_error_status":true}`),
				Chain:       []string{"http", "extract", "split", "port-scan", "collect", "markdown-report"},
			},
			{
				Title:       "Mandare il report a un webhook",
				Description: "Senza corpo fisso, http invia in POST il dato in ingresso come JSON: qui il report di markdown-report, verso un sistema che lo archivia.",
				Config:      json.RawMessage(`{"url":"https://hooks.example.com/checkmate/report","method":"POST","timeout_ms":10000}`),
				Chain:       []string{"port-scan", "markdown-report", "http"},
			},
			{
				Title:       "Segnale di fine esecuzione con corpo fisso",
				Description: "Un corpo scritto nella configurazione, per un servizio di monitoraggio che aspetta un battito a ogni run. Con un corpo fisso il Content-Type va indicato negli header.",
				Config:      json.RawMessage(`{"url":"https://status.example.com/api/heartbeat/vuln-scan","method":"POST","headers":{"Content-Type":"application/json"},"body":"{\"source\":\"checkmate\",\"status\":\"ok\"}"}`),
				Chain:       []string{"csv", "port-scan", "collect", "http"},
			},
			{
				Title:       "Inventario autenticato con un token dall'ambiente",
				Description: "Il token della CMDB sta nella variabile CMDB_TOKEN (in PLUGIN_ENV_ALLOW) e l'operatore lo lega all'host con HTTP_SECRET_HOSTS=CMDB_TOKEN@cmdb.example.com: nel workflow c'è solo il nome. Le righe vanno a asset-meta-sync, che aggiorna i proprietari.",
				Config:      json.RawMessage(`{"url":"https://cmdb.example.com/api/v2/servers","method":"GET","bearer_token_env":"CMDB_TOKEN","headers":{"Accept":"application/json"},"fail_on_error_status":true}`),
				Chain:       []string{"http", "extract", "asset-meta-sync"},
			},
		},
	}
}

func main() { serve.Serve(httpcall{}) }
