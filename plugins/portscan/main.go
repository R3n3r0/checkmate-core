// portscan e' lo scanner di porte vero e proprio: TCP connect su un elenco di
// porte, in parallelo, con timeout e ritentativi.
//
// Si distingue da hello-scan, che resta l'esempio didattico del doppio runtime
// (.so e subprocess) e accetta solo una lista esplicita di porte. Qui servono
// gli intervalli, gli insiemi predefiniti, il parallelismo e un risultato in
// forma tabellare confrontabile con un atteso.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

// Tetti alle risorse di una singola esecuzione. Chi scrive un workflow non deve
// poter esaurire i descrittori del plugin (concurrency enorme) ne' tenerlo
// occupato per giorni (retries e timeout enormi su 65535 porte filtrate).
const (
	maxParallelismo = 1024
	maxRitentativi  = 5
	maxTimeoutMs    = 30000 // per singola connessione
)

type config struct {
	// Host bersaglio. Se vuoto si prende dal dato in ingresso.
	Host string `json:"host"`
	// HostPath estrae l'host da un oggetto in ingresso (es. una riga di CSV:
	// "host", oppure "asset.indirizzo").
	HostPath string `json:"host_path"`
	// Porte accetta numeri, intervalli e nomi di insieme, separati da virgola:
	// "22,80,443", "8000-8100", "top20,web".
	Porte string `json:"ports"`
	// Parallelismo: quante connessioni contemporanee. Default 64.
	Parallelismo int `json:"concurrency"`
	// TimeoutMs per singola connessione. Default 800.
	TimeoutMs int `json:"timeout_ms"`
	// Ritentativi su porte risultate chiuse: una rete che perde pacchetti fa
	// sembrare chiuso cio' che e' solo lento. Default 0.
	Ritentativi int `json:"retries"`
}

type portscan struct{}

func (portscan) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "port-scan",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla quali porte TCP di un host accettano connessioni: numeri, intervalli o insiemi pronti (top20, top100, web, db). Non richiede strumenti esterni e non riconosce i servizi (per quello c'è nmap-scan); emette un finding open-port per ogni porta aperta.",
		// Si collega all'host della config o del nodo a monte, anche interno, e
		// prova molte porte: è una scansione.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "ports":{"type":"string","title":"Porte","default":"top20","description":"Numeri, intervalli e insiemi: 22,80,443 · 8000-8100 · top20 · top100 · web · db"},
    "concurrency":{"type":"integer","title":"Parallelismo","default":64,"maximum":1024},
    "timeout_ms":{"type":"integer","title":"Timeout per porta (ms)","default":800,"maximum":30000},
    "retries":{"type":"integer","title":"Ritentativi","default":0,"minimum":0,"maximum":5,"description":"Riprova le porte risultate chiuse: su reti lente riduce i falsi negativi"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da scansionare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "scanresult", Description: "host, porte aperte e chiuse, durata"},
			{Name: "open_ports", Type: "portlist", Description: "Solo le porte aperte"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Un finding open-port per porta aperta"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"port", "open"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Porte più comuni di un server, poi banner e CVE",
				Description: "Prova le 100 porte più usate di un server. La tabella mostra ogni porta con aperta sì/no; il result va a banner-grab, che legge prodotto e versione dei servizi, e cve-lookup cerca le CVE note.",
				Config:      json.RawMessage(`{"host":"192.0.2.10","ports":"top100"}`),
				Chain:       []string{"port-scan", "banner-grab", "cve-lookup"},
			},
			{
				Title:       "Porte web e database di un elenco di host",
				Description: "Un csv con colonna host manda gli host uno alla volta: port-scan prova le porte web e database di ciascuno, con un ritentativo e timeout più largo per le reti lente, e collect raccoglie i finding open-port per un report unico.",
				Config:      json.RawMessage(`{"host_path":"host","ports":"web,db","timeout_ms":1500,"retries":1}`),
				Chain:       []string{"csv", "port-scan", "collect", "markdown-report"},
			},
			{
				Title:       "Porte aperte confrontate con quelle attese",
				Description: "Scansiona le prime 1024 porte e passa open_ports a baseline-diff, che le confronta con l'inventario importato: l'allarme parte solo se si apre o si chiude una porta rispetto all'atteso.",
				Config:      json.RawMessage(`{"host":"203.0.113.5","ports":"1-1024","concurrency":128}`),
				Chain:       []string{"import-inventory", "port-scan", "baseline-diff", "alert", "notify"},
			},
		},
	}
}

var Plugin plugincontract.Plugin = portscan{}

func main() { serve.Serve(Plugin) }
