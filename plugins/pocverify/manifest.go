package main

// Il manifest del plugin poc-verify: nome, categoria, schema della config,
// porte e effetti dichiarati.

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

func (pocVerify) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "poc-verify",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryExploit,
		Description: "Costruisce con un LLM una prova di concetto per ogni finding ed esegue SOLO una verifica non distruttiva da un'allowlist fissa (header, valore riflesso con un marcatore benigno, banner/versione, raggiungibilità, setup X11) verso il solo asset del finding, tutto via netguard. Emette finding poc-verified di conferma o smentita; l'esito è deterministico, il modello suggerisce solo il controllo.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "provider":{"type":"string","title":"Provider","enum":["anthropic","openai","offline"],"description":"Vuoto = automatico (la prima chiave presente, altrimenti offline)"},
    "model":{"type":"string","title":"Modello"},
    "base_url":{"type":"string","title":"Base URL (solo openai)","description":"La chiave viene mandata solo se coincide con OPENAI_BASE_URL"},
    "api_key_env":{"type":"string","title":"Variabile con la chiave API","description":"Default ANTHROPIC_API_KEY / OPENAI_API_KEY. Va elencata in PLUGIN_ENV_ALLOW"},
    "timeout_s":{"type":"integer","title":"Timeout (s)","default":30,"minimum":1,"maximum":120},
    "solo_cve":{"type":"boolean","title":"Solo finding con CVE","default":false,"description":"Verifica solo i finding con una CVE (key o evidenza, anche quella di exploit-intel)"},
    "max_verifiche":{"type":"integer","title":"Finding verificati al massimo","default":25,"minimum":1,"maximum":200},
    "alza_gravita":{"type":"boolean","title":"Alza la gravità se confermato","default":false,"description":"Alza di un grado la gravità del finding emesso, ma solo quando la verifica conferma"},
    "per_x11":{"type":"array","title":"Display X11 ammessi","items":{"type":"integer","minimum":0,"maximum":255},"description":"Porta 6000+display. Vuoto = solo il display 0 (porta 6000)"},
    "fail_on_error":{"type":"boolean","title":"Fallisci se il provider non risponde","default":false}
  }
}`),
		Inputs: findingkit.Ingressi("Finding da verificare con una PoC non distruttiva"),
		Outputs: []plugincontract.Port{
			{Name: "findings", Type: plugincontract.TypeFindings, Description: "Finding poc-verified: uno per verifica, con l'esito e la prova"},
			{Name: "poc", Type: "poc", Description: "Oggetto testuale delle PoC (impatto, passi, esito, prova) per ai-report o notify"},
			{Name: "report", Type: "report", Description: "Riepilogo delle verifiche in Markdown"},
		},
		UI: plugincontract.ResultUI{Type: "text"},
		// intrusive: esegue una verifica attiva verso il bersaglio.
		// net:public e net:private: l'asset può essere pubblico o interno.
		// secrets: la chiave API del modello letta da *_env o dalle variabili.
		// NON RawNetwork: ogni connessione (bersaglio e LLM) passa da netguard,
		// quindi gli ambiti del team la confinano in tempo reale.
		Effects: []plugincontract.Effect{
			plugincontract.EffectIntrusive,
			plugincontract.EffectNetPublic,
			plugincontract.EffectNetPrivate,
			plugincontract.EffectSecrets,
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Verifica le CVE con exploit pubblico",
				Description: "Dopo cve-lookup ed exploit-intel, poc-verify costruisce una PoC per i soli finding con CVE e ne verifica la raggiungibilità o gli header; i finding poc-verified confermati alzano la gravità.",
				Config:      json.RawMessage(`{"solo_cve":true,"alza_gravita":true,"max_verifiche":50}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "exploit-intel", "poc-verify", "ai-report"},
			},
			{
				Title:       "Desktop X11 esposti",
				Description: "Sui finding di remote-access-audit controlla il setup X11 (display 0 e 1): esito ESPOSTO solo se il server accetta la connessione senza autorizzazione.",
				Config:      json.RawMessage(`{"per_x11":[0,1],"provider":"offline"}`),
				Chain:       []string{"remote-access-audit", "poc-verify", "notify"},
			},
		},
	}
}
