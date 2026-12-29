package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (changewatch) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "change-watch",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryDiff,
		Description: "Sorveglia l'impronta del certificato TLS di un servizio, dei record DNS di un nome (A, AAAA, CNAME, MX, NS, TXT) o del contenuto di una pagina web, ignorando le parti dinamiche. Confronta con le impronte attese ed emette changed solo se qualcosa è cambiato; emette finding change-watch.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "required":["watches"],
  "properties":{
    "watches":{"type":"array","title":"Oggetti sorvegliati","maxItems":50,"items":{
      "type":"object",
      "required":["type","target"],
      "properties":{
        "type":{"type":"string","title":"Tipo","enum":["tls","dns","http"]},
        "target":{"type":"string","title":"Bersaglio","description":"tls: host[:porta] o URL; dns: nome; http: URL"},
        "id":{"type":"string","title":"Identificativo","description":"Key del finding. Vuoto = ricavato da tipo e bersaglio"},
        "expected":{"type":"array","title":"Impronte attese","description":"SHA-256 in esadecimale, come in result. Vuoto = solo osservazione","maxItems":10,"items":{"type":"string"}},
        "port":{"type":"integer","title":"Porta (tls)","minimum":1,"maximum":65535},
        "sni":{"type":"string","title":"SNI (tls)"},
        "fingerprint_of":{"type":"string","title":"Impronta di (tls)","enum":["certificate","public-key"],"default":"certificate"},
        "records":{"type":"array","title":"Record (dns)","description":"Vuoto = tutti","items":{"type":"string","enum":["A","AAAA","CNAME","MX","NS","TXT"]},"maxItems":6},
        "ignore":{"type":"array","title":"Parti da ignorare (http)","description":"Espressioni regolari RE2 tolte dalla pagina prima dell'impronta","maxItems":20,"items":{"type":"string","maxLength":500}},
        "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi (http)","default":false}
      }
    }},
    "resolver":{"type":"string","title":"Resolver","description":"ip:porta del resolver per gli oggetti dns. Vuoto = quello di sistema"},
    "drift_severity":{"type":"string","title":"Gravità di un cambio","enum":["info","low","medium","high","critical"],"default":"medium"},
    "max_body_bytes":{"type":"integer","title":"Byte letti di una pagina","default":1048576,"minimum":1,"maximum":8388608},
    "watch_timeout_ms":{"type":"integer","title":"Timeout per oggetto (ms)","default":10000,"maximum":60000},
    "timeout_ms":{"type":"integer","title":"Timeout totale (ms)","default":60000,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "expected", Type: plugincontract.TypeAny, Description: "Impronte attese da un nodo a monte: oggetto {id: impronta o lista di impronte}. Vale per gli oggetti senza expected in configurazione"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "changewatchresult", Description: "Impronta osservata di ogni oggetto e confronto con quelle attese"},
			{Name: "changed", Type: "alert", Description: "Oggetti la cui impronta non è fra quelle attese (emesso solo se ce ne sono)"},
			{Name: "ok", Type: "status", Description: "Emesso quando tutti gli oggetti sono stati osservati e nessuno è cambiato"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding change-watch, uno per oggetto"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"id", "status", "fingerprint", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Certificato e DNS del sito principale",
				Description: "Il certificato di www.example.com è legato alla sua chiave pubblica, che resta uguale ai rinnovi; i record A e MX del dominio a quelli noti. Se una delle impronte cambia, changed fa partire alert e notify. Le impronte da incollare in expected si leggono nel result del primo run.",
				Config:      json.RawMessage(`{"watches":[{"type":"tls","target":"www.example.com","fingerprint_of":"public-key","expected":["5f1b2c0e4a7d9e8f6a3b1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"]},{"type":"dns","target":"example.com","records":["A","MX"],"expected":["0d4f6b8a2c1e3f5a7b9c0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f1a3b5c7d9e0f21"]}],"drift_severity":"high"}`),
				Chain:       []string{"change-watch", "alert", "notify"},
			},
			{
				Title:       "Pagina di login senza parti dinamiche",
				Description: "Sorveglia il contenuto della pagina di login ignorando token CSRF e timestamp, che cambiano a ogni richiesta: un cambio dell'impronta può voler dire una modifica non autorizzata (defacement, script iniettato). Senza expected il cambio si vede come finding cambiato nello storico.",
				Config:      json.RawMessage(`{"watches":[{"type":"http","target":"https://www.example.com/login","ignore":["name=\"csrf_token\" value=\"[^\"]*\"","[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?"]}]}`),
				Chain:       []string{"change-watch", "markdown-report", "notify"},
			},
			{
				Title:       "Nameserver delegati di più domini",
				Description: "Il record NS di ogni dominio dell'azienda, interrogato sul resolver indicato: un cambio di delega non pianificato è uno dei primi segni di un dominio dirottato. notify riceve solo i domini cambiati.",
				Config:      json.RawMessage(`{"watches":[{"type":"dns","target":"example.com","records":["NS"]},{"type":"dns","target":"example.org","records":["NS"]}],"resolver":"192.0.2.53:53","watch_timeout_ms":5000}`),
				Chain:       []string{"change-watch", "notify"},
			},
		},
		// net:public e net:private: certificato TLS, record DNS (anche dal
		// resolver della config) e pagina web di bersagli scelti dalla config o
		// dal nodo a monte. Una lettura per oggetto: niente intrusive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}
