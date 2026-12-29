package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
)

func (rdapdomain) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "rdap-domain",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Legge dal registro pubblico del dominio (RDAP, il successore di WHOIS) registrar, scadenza, stati, nameserver e DNSSEC, per non farsi scadere un dominio. Non richiede chiavi né strumenti esterni. Emette finding domain: scadenza, DNSSEC non attivo, trasferimenti non bloccati.",
		// Solo il bootstrap di IANA e i server RDAP pubblici che indica.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "domain":{"type":"string","title":"Dominio","description":"Es. example.com. Un sottodominio si riduce al dominio registrato. Vuoto = preso dal nodo a monte"},
    "domain_path":{"type":"string","title":"Dominio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. domain"},
    "warn_days":{"type":"integer","title":"Avviso di scadenza (giorni)","default":30,"minimum":1,"maximum":365},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":30000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "domain", Type: plugincontract.TypeAny, Description: "Dominio da verificare (stringa o oggetto, vedi domain_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "rdapdomain", Description: "Registrar, date, stati, nameserver e DNSSEC"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding domain: expiry, dnssec, transfer-lock"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "value", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Scadenza del dominio aziendale",
				Description: "Controllo periodico di un dominio: la scadenza diventa medium due mesi prima e high quando il dominio è scaduto o in cancellazione. Nella tabella vedi registrar, date, stati, nameserver e DNSSEC; il report dei finding arriva con notify.",
				Config:      json.RawMessage(`{"domain":"example.com","warn_days":60}`),
				Chain:       []string{"rdap-domain", "markdown-report", "notify"},
			},
			{
				Title:       "Scadenze di un elenco di domini",
				Description: "Un csv con colonna domain manda i domini uno alla volta: rdap-domain gira una volta per riga leggendo il nome dal campo domain, e collect raccoglie i risultati per un report unico.",
				Config:      json.RawMessage(`{"domain_path":"domain","warn_days":45}`),
				Chain:       []string{"csv", "rdap-domain", "collect", "markdown-report"},
			},
			{
				Title:       "Dal nome di un sito al dominio registrato",
				Description: "Un nodo constant con il nome del sito, per esempio www.example.com: il plugin lo riduce al dominio registrato (example.com) e interroga il suo registro. Il timeout più lungo aiuta con i registri lenti; i finding finiscono in un report.",
				Config:      json.RawMessage(`{"timeout_ms":60000}`),
				Chain:       []string{"constant", "rdap-domain", "markdown-report"},
			},
		},
	}
}
