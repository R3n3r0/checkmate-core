// alert trasforma un dato qualunque in un ALLARME STRUTTURATO: titolo,
// severita', sommario e impronta. Non spedisce nulla — la consegna e' compito
// del nodo notify. Separare le due cose serve: la stessa politica di severita'
// vale per tutti i canali, e cambiare canale non deve significare riscrivere
// come si decide cosa e' grave.
//
// Nel flow parte solo quando il nodo a monte emette qualcosa, grazie
// all'esecuzione condizionale dell'engine; e a sua volta non emette nulla se
// l'allarme resta sotto la soglia, cosi' il resto del ramo (la notifica) non
// gira affatto.
//
// Per i finding non serve: hanno gia' una gravita', e notify li accetta
// direttamente sulla porta findings con la sua min_severity. alert resta per
// i dati che una gravita' non ce l'hanno (un drift, un esito di expect, una
// risposta HTTP) e per i flow gia' salvati.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type alert struct{}

func (alert) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "alert",
		Version:     "0.2.1",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryAlert,
		Description: "Prepara un allarme strutturato (titolo, gravità, impronta) e lo lascia passare solo sopra la soglia. Non invia nulla: collegalo a notify. Per i finding non serve: collega i finding direttamente a notify con min_severity.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "title":{"type":"string","title":"Titolo","default":"Allarme"},
    "severity":{"type":"string","title":"Severita'","enum":["info","low","medium","high","critical"],"default":"high"},
    "severity_path":{"type":"string","title":"Severita' dal dato","description":"Percorso da cui leggerla, es. risultato.livello. Vince sulla severita' fissa"},
    "summary_path":{"type":"string","title":"Sommario dal dato","description":"Percorso della riga leggibile. Vuoto = riassunto automatico"},
    "min_severity":{"type":"string","title":"Soglia minima","enum":["info","low","medium","high","critical"],"default":"info","description":"Sotto questa soglia il nodo non emette: il ramo a valle non viene eseguito"},
    "fingerprint_path":{"type":"string","title":"Impronta dal dato","description":"Campo che identifica l'allarme fra esecuzioni diverse. Vuoto = hash del contenuto"}
  }
}`),
		// La porta si chiama ancora "drift" per non rompere i flow gia' salvati,
		// ma accetta qualunque cosa: un allarme puo' nascere da un diff come da
		// una scansione o da una chiamata HTTP.
		Inputs: []plugincontract.Port{
			{Name: "drift", Type: plugincontract.TypeAny, Description: "Il dato che ha causato l'allarme", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "alert", Type: "alert", Description: "Allarme strutturato; assente se sotto la soglia"},
			{Name: "severity", Type: "string", Description: "Severita' assegnata"},
		},
		UI: plugincontract.ResultUI{Type: "severity"},
		Examples: []plugincontract.Example{
			{
				Title:       "Allarme sul drift delle porte",
				Description: "Quando baseline-diff trova porte aperte non previste o previste ma chiuse, prepara un allarme high con un'impronta stabile per host, così notify non ripete lo stesso avviso a ogni giro.",
				Config:      json.RawMessage(`{"title":"Porte diverse dal previsto","severity":"high","summary_path":"host","fingerprint_path":"host"}`),
				Chain:       []string{"import-inventory", "port-scan", "baseline-diff", "alert", "notify"},
			},
			{
				Title:       "Allarme sulle differenze da una tabella attesa",
				Description: "Dopo expect, fa partire la notifica solo se ci sono righe diverse dal previsto; la gravità è medium perché di solito è una configurazione cambiata, non un attacco.",
				Config:      json.RawMessage(`{"title":"Risultati diversi dagli attesi","severity":"medium","min_severity":"medium"}`),
				Chain:       []string{"csv", "reach", "collect", "expect", "alert", "notify"},
			},
		},
		// none: costruisce l'allarme dai dati in ingresso; non manda nulla, lo fa
		// notify a valle.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

var Plugin plugincontract.Plugin = alert{}

func main() { serve.Serve(Plugin) }
