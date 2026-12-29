// expect confronta i risultati reali con quelli attesi, dove gli attesi sono
// una tabella — tipicamente un CSV letto in modo "table".
//
// E' il nodo generico di cui baseline-diff e' il caso particolare: quello sa
// confrontare solo porte contro un inventario, questo confronta qualunque
// colonna di qualunque risultato, quindi vale sia per una scansione di porte
// sia per un controllo di raggiungibilita'.
//
// Come baseline-diff, emette su "drift" SOLO quando qualcosa non torna: il
// ramo dell'allarme a valle parte da se', senza un nodo di condizione in mezzo.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Chiave e' la colonna che identifica la riga (es. "host", "domain").
	Chiave string `json:"key"`
	// ChiaveAttesi, se la stessa colonna si chiama diversamente nel CSV.
	ChiaveAttesi string `json:"expected_key"`
	// Confronta elenca le colonne da confrontare. Ogni voce e' "campo" se il
	// nome coincide nelle due tabelle, oppure "campo_reale=campo_atteso".
	Confronta []string `json:"compare"`
	// ComeInsieme elenca i campi (lato reale) i cui valori sono elenchi da
	// confrontare senza tenere conto dell'ordine: "22,443" e "443,22" sono la
	// stessa cosa, e per una lista di porte e' l'unico confronto sensato.
	ComeInsieme []string `json:"as_set"`
	// MancantiIgnorati: una riga attesa senza corrispondenza reale non e' un
	// problema. Di default lo e'.
	MancantiIgnorati bool `json:"ignore_missing"`
	// ExtraIgnorati: una riga reale non prevista dagli attesi non e' un
	// problema. Di default lo e' — un host che compare dal nulla e' esattamente
	// cio' che si vuole scoprire.
	ExtraIgnorati bool `json:"ignore_extra"`
	// SenzaMaiuscole confronta ignorando maiuscole e minuscole.
	SenzaMaiuscole bool `json:"case_insensitive"`
}

type expect struct{}

func (expect) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "expect",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryDiff,
		Description: "Confronta i risultati reali di una scansione o di un controllo con una tabella di attesi (di solito un CSV), colonna per colonna. Segnala righe diverse, mancanti o non previste ed emette drift solo se c'è una differenza, per far partire un allarme. Non richiede strumenti esterni.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "key":{"type":"string","title":"Colonna chiave","description":"Identifica la riga nelle due tabelle, es. host"},
    "expected_key":{"type":"string","title":"Colonna chiave negli attesi","description":"Solo se nel CSV si chiama diversamente"},
    "compare":{"type":"array","title":"Colonne da confrontare","items":{"type":"string"},"description":"campo · oppure campo_reale=campo_atteso"},
    "as_set":{"type":"array","title":"Confronta come insieme","items":{"type":"string"},"description":"Campi il cui valore e' un elenco: l'ordine non conta"},
    "ignore_missing":{"type":"boolean","title":"Ignora gli attesi non trovati","default":false},
    "ignore_extra":{"type":"boolean","title":"Ignora i reali non previsti","default":false},
    "case_insensitive":{"type":"boolean","title":"Ignora maiuscole/minuscole","default":false}
  },
  "required":["key","compare"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "actual", Type: plugincontract.TypeAny, Description: "Risultati reali: una lista di oggetti (da collect) o un oggetto solo", Required: true},
			{Name: "expected", Type: plugincontract.TypeAny, Description: "Tabella attesa: una lista di oggetti (da csv in modo table)", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "drift", Type: "alert", Description: "Differenze rilevate (emesso solo se ce ne sono)"},
			{Name: "ok", Type: "status", Description: "Emesso quando tutto corrisponde"},
			{Name: "report", Type: plugincontract.TypeAny, Description: "Il confronto completo, emesso sempre"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"key", "esito", "campo", "atteso", "reale"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Porte aperte di più host contro un CSV di inventario",
				Description: "Un csv di host fa girare port-scan una volta per host e collect ne raccoglie i risultati su actual; un secondo csv in modo table, con colonne host e porte (es. \"22,443\"), va su expected. as_set fa ignorare l'ordine delle porte: drift parte per ogni host con porte diverse, mancante o non previsto.",
				Config:      json.RawMessage(`{"key":"host","compare":["open=porte"],"as_set":["open"]}`),
				Chain:       []string{"csv", "port-scan", "collect", "expect", "alert", "notify"},
			},
			{
				Title:       "Raggiungibilità dei domini attesi",
				Description: "reach controlla ogni dominio dell'elenco e collect raccoglie gli esiti; il CSV degli attesi ha colonne dominio e raggiungibile (true o false). Il nome della chiave diverso si indica con expected_key; con ignore_extra un dominio controllato ma assente dal CSV non conta.",
				Config:      json.RawMessage(`{"key":"target","expected_key":"dominio","compare":["reachable=raggiungibile"],"ignore_extra":true}`),
				Chain:       []string{"csv", "reach", "collect", "expect", "alert", "notify"},
			},
			{
				Title:       "Versione TLS negoziata per ogni sito",
				Description: "tls-check gira per ogni sito e riporta la versione negoziata, es. \"TLS 1.3\"; il CSV degli attesi ha colonne host e tls. Con case_insensitive \"tls 1.3\" scritto a mano nel CSV vale lo stesso. Un sito che scende a TLS 1.2 compare come riga diversa.",
				Config:      json.RawMessage(`{"key":"host","compare":["tls_version=tls"],"case_insensitive":true}`),
				Chain:       []string{"csv", "tls-check", "collect", "expect", "alert"},
			},
		},
		// none: confronta due ingressi in memoria.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func main() { serve.Serve(expect{}) }
