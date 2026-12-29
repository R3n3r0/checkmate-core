package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

type tlscheck struct{}

func (tlscheck) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "tls-check",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla il certificato HTTPS/TLS di un servizio (scadenza, catena di fiducia, nome, chiavi e firme deboli) e se il server accetta ancora TLS 1.0/1.1. Utile per sorvegliare i rinnovi. Non richiede strumenti esterni; emette finding tls-certificate e tls-protocol.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"Hostname, IP o URL (https://host:porta). Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "port":{"type":"integer","title":"Porta","default":443,"minimum":1,"maximum":65535,"description":"Vuoto = quella della URL, altrimenti 443"},
    "sni":{"type":"string","title":"SNI","description":"Nome presentato al server e verificato sul certificato. Vuoto = l'host, se non e' un IP"},
    "timeout_ms":{"type":"integer","title":"Timeout per handshake (ms)","default":10000,"maximum":120000},
    "warn_days":{"type":"integer","title":"Avviso scadenza (giorni)","default":30,"minimum":1,"maximum":3650}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da verificare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "tlsresult", Description: "Certificato, catena, versione e cipher, versioni legacy accettate"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding tls-certificate e tls-protocol"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "ok", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Scadenza del certificato di un sito",
				Description: "Controllo periodico di un sito HTTPS: avvisa con gravità medium tre settimane prima della scadenza e con high quando è scaduto. Nella tabella vedi una riga per controllo, compresi quelli superati.",
				Config:      json.RawMessage(`{"host":"example.com","warn_days":21}`),
				Chain:       []string{"tls-check", "markdown-report", "notify"},
			},
			{
				Title:       "Servizio TLS su porta non standard, raggiunto per IP",
				Description: "Per un pannello o un'API su una porta diversa dalla 443 raggiunta per indirizzo: con sni indichi il nome da presentare e da verificare sul certificato.",
				Config:      json.RawMessage(`{"host":"192.0.2.10","port":8443,"sni":"api.example.com","timeout_ms":5000}`),
				Chain:       []string{"tls-check", "risk-score", "markdown-report"},
			},
			{
				Title:       "Certificati di un elenco di siti",
				Description: "Un csv con colonna host manda i siti uno alla volta: tls-check gira una volta per riga leggendo l'host dal campo host, e collect raccoglie i risultati per un report unico.",
				Config:      json.RawMessage(`{"host_path":"host","warn_days":30}`),
				Chain:       []string{"csv", "tls-check", "collect", "markdown-report"},
			},
		},
		// net:public e net:private: pochi handshake TLS verso l'host della config
		// o del nodo a monte, per leggere il certificato e provare TLS 1.0/1.1.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}
