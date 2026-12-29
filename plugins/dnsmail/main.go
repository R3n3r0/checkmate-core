// dns-mail verifica la configurazione DNS di un dominio per la posta e i
// certificati: MX, SPF, DMARC, CAA e MTA-STS.
//
// Le interrogazioni vanno al resolver di sistema o, se indicato, a quello
// scelto in configurazione. In quel caso la connessione passa da netguard: il
// resolver e' una destinazione scelta da chi scrive il workflow, e non deve
// poter essere un endpoint di metadata cloud.
//
// I lookup passano da un'interfaccia (risolutore), cosi' i test non
// dipendono dal DNS reale.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type dnsmail struct{}

func (dnsmail) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "dns-mail",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla i record DNS che proteggono la posta e i certificati di un dominio: MX, SPF, DMARC, CAA e MTA-STS (record mancanti o doppi, policy deboli, troppi lookup SPF). Utile contro lo spoofing delle email; non richiede strumenti esterni. Emette finding dns-mail.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "domain":{"type":"string","title":"Dominio","description":"Dominio, URL o indirizzo email. Vuoto = preso dal nodo a monte"},
    "domain_path":{"type":"string","title":"Dominio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. domain"},
    "resolver":{"type":"string","title":"Resolver","description":"ip:porta del resolver DNS, es. 192.0.2.53:53. Vuoto = quello di sistema"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":10000,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "domain", Type: plugincontract.TypeAny, Description: "Dominio da verificare (stringa o oggetto, vedi domain_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "dnsmailresult", Description: "Record MX, SPF, DMARC, CAA e MTA-STS trovati"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding dns-mail"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "ok", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Protezione antispoofing di un dominio",
				Description: "Controllo periodico di SPF, DMARC, MX, CAA e MTA-STS di un dominio con il resolver di sistema. Nella tabella vedi una riga per controllo, compresi quelli superati; il report dei finding (per esempio SPF senza -all o DMARC con p=none) arriva con notify.",
				Config:      json.RawMessage(`{"domain":"example.com"}`),
				Chain:       []string{"dns-mail", "markdown-report", "notify"},
			},
			{
				Title:       "Domini da un elenco di indirizzi email",
				Description: "Un csv con colonna email manda gli indirizzi uno alla volta: dns-mail ne ricava il dominio dal campo email e interroga il resolver indicato invece di quello di sistema. collect raccoglie i risultati per un report unico.",
				Config:      json.RawMessage(`{"domain_path":"email","resolver":"192.0.2.53:53"}`),
				Chain:       []string{"csv", "dns-mail", "collect", "markdown-report"},
			},
			{
				Title:       "Sottodominio che invia newsletter",
				Description: "Accetta anche una URL, da cui prende il nome. Se il sottodominio non ha un suo record DMARC vale quello del dominio padre (la sua sp, se c'è): il risultato dice da dove è stato ereditato. Timeout più lungo per un SPF con molti include.",
				Config:      json.RawMessage(`{"domain":"https://news.example.com/","timeout_ms":20000}`),
				Chain:       []string{"dns-mail", "markdown-report"},
			},
		},
		// net:public per i record DNS del dominio (MX, SPF, DMARC, CAA,
		// _mta-sts), dal resolver di sistema; net:private perché il resolver
		// della config può essere interno. Solo query DNS, nessun HTTP.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func (dnsmail) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	resolver, err := validaConfig(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviDominio(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	dominio, err := NormalizzaDominio(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, racc := Verifica(ctx, nuovoRisolutore(resolver, timeout), dominio)
	if resolver != "" {
		res["resolver"] = resolver
	}
	render, _ := json.Marshal(map[string]any{"rows": racc.righe})
	dati := map[string]any{"result": res}
	// Con un lookup fallito per un errore del DNS (timeout, SERVFAIL) il quadro
	// e' incompleto: un record "mancante" potrebbe solo non essere arrivato.
	// L'uscita findings resta muta, invece di far chiudere all'host finding
	// ancora validi o di aprirne di falsi.
	if !racc.incompleto {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(racc.findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

var Plugin plugincontract.Plugin = dnsmail{}

func main() { serve.Serve(Plugin) }
