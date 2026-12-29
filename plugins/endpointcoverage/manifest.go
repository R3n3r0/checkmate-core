package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

type endpointcoverage struct{}

func (endpointcoverage) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "endpoint-coverage",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryDiff,
		Description: "Confronta i dispositivi di Defender for Endpoint e Intune (una app Entra in sola lettura) con gli host scoperti e i computer di AD: agenti mancanti, stantii o compromessi, antivirus disattivato, dispositivi non conformi. Match incerti a parte. Finding endpoint-coverage solo con paginazione completa.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "providers":{"type":"array","title":"Fonti","items":{"type":"string","enum":["defender","intune"]},"description":"EDR e MDM da interrogare"},
    "tenant_id":{"type":"string","title":"Tenant Entra ID","description":"GUID o dominio del tenant"},
    "client_id":{"type":"string","title":"Client ID dell'app","description":"GUID dell'app registrata con permessi di sola lettura"},
    "client_secret_env":{"type":"string","title":"Segreto da variabile d'ambiente","description":"Nome della variabile, es. ENTRA_COVERAGE_SECRET. Va elencata in PLUGIN_ENV_ALLOW"},
    "defender_region":{"type":"string","title":"Regione API Defender","enum":["global","eu","us","uk"],"default":"global"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo dell'host negli oggetti in discovered, es. ip"},
    "exclude":{"type":"array","title":"Host esclusi","items":{"type":"string"},"description":"Glob di host da non valutare, es. printer-*, 10.0.9.*"},
    "edr_stale_days":{"type":"integer","title":"EDR stantio dopo (giorni)","default":7,"minimum":1,"maximum":365},
    "mdm_stale_days":{"type":"integer","title":"MDM stantio dopo (giorni)","default":30,"minimum":1,"maximum":365},
    "require_mdm":{"type":"boolean","title":"MDM obbligatorio","default":false,"description":"Segnala gli host scoperti che Intune non conosce"},
    "ip_only_uncovered":{"type":"boolean","title":"Host con il solo IP: scoperti","default":false,"description":"Senza, un host noto solo per IP e senza dispositivo con quell'indirizzo è incerto"},
    "include_stale_computers":{"type":"boolean","title":"Anche i computer di AD stantii","default":false},
    "expected_inputs":{"type":"integer","title":"Ingressi attesi","default":0,"minimum":0,"maximum":2,"description":"Sotto questo numero di ingressi arrivati il nodo non emette findings"},
    "max_discovered":{"type":"integer","title":"Massimo host","default":50000,"minimum":1,"maximum":200000},
    "max_devices":{"type":"integer","title":"Massimo dispositivi per fonte","default":200000,"minimum":1,"maximum":1000000},
    "timeout_ms":{"type":"integer","title":"Timeout per richiesta (ms)","default":60000,"minimum":1,"maximum":300000}
  },
  "required":["providers","tenant_id","client_id","client_secret_env"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "discovered", Type: plugincontract.TypeAny, Required: true, Description: "Host scoperti: lista di host o di oggetti (hosts di smb-audit, result di port-scan, righe di csv)"},
			{Name: "computers", Type: plugincontract.TypeAny, Description: "Facoltativo: i computers di ad-ldap-audit"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "Conteggi per stato, esito di ogni fonte, dispositivi non associati ad alcun host"},
			{Name: "uncovered", Type: plugincontract.TypeAny, Description: "Host senza protezione efficace: agente mancante, stantio, compromesso o antivirus disattivato"},
			{Name: "covered", Type: plugincontract.TypeAny, Description: "Host con l'agente attivo, con il dispositivo associato"},
			{Name: "uncertain", Type: plugincontract.TypeAny, Description: "Host con un match ambiguo, da verificare a mano"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding endpoint-coverage"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"host", "edr", "mdm", "match", "note"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Host SMB e computer di AD senza Defender",
				Description: "smb-audit porta gli host visti in rete (con nome e IP), ad-ldap-audit i computer del dominio. Con expected_inputs 2 i finding non si risolvono se uno dei due rami non arriva. Il segreto dell'app sta in ENTRA_COVERAGE_SECRET, elencata in PLUGIN_ENV_ALLOW.",
				Config:      json.RawMessage(`{"providers":["defender"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"ENTRA_COVERAGE_SECRET","defender_region":"eu","expected_inputs":2}`),
				Chain:       []string{"smb-audit", "ad-ldap-audit", "endpoint-coverage", "servicenow-ticket"},
			},
			{
				Title:       "Host non protetti sotto scansione approfondita",
				Description: "Gli host di port-scan senza EDR (uscita uncovered) passano da split a nmap-scan, e da lì a cve-lookup e kev-check: le macchine che nessuno sorveglia sono le prime da guardare.",
				Config:      json.RawMessage(`{"providers":["defender"],"tenant_id":"11111111-2222-3333-4444-555555555555","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"ENTRA_COVERAGE_SECRET","host_path":"host","ip_only_uncovered":true,"exclude":["10.0.9.*"]}`),
				Chain:       []string{"port-scan", "endpoint-coverage", "split", "nmap-scan", "cve-lookup", "kev-check"},
			},
			{
				Title:       "Conformità Intune dei portatili",
				Description: "Defender e Intune insieme sui computer di AD: oltre agli agenti, i dispositivi non conformi o che non si sincronizzano da 30 giorni, e con require_mdm quelli che Intune non conosce. notify manda il riepilogo.",
				Config:      json.RawMessage(`{"providers":["defender","intune"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"ENTRA_COVERAGE_SECRET","require_mdm":true,"mdm_stale_days":30}`),
				Chain:       []string{"ad-ldap-audit", "endpoint-coverage", "notify"},
			},
		},
		// net:public verso login.microsoftonline.com, Microsoft Graph e l'API di
		// Defender, a host fissi; secrets per client_secret_env. Solo letture.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectSecrets},
	}
}
