// csv legge un testo CSV e ne manda le righe nel flow UNA ALLA VOLTA: il
// sottografo a valle viene eseguito una volta per riga, con la riga come
// oggetto (chiavi prese dall'intestazione, se presente).
//
// L'iterazione non e' qualcosa che questo plugin possa fare da se': rieseguire i
// nodi a valle e' una decisione dell'engine. Qui ci si limita a restituire le
// righe in Output.Items, e l'host fa il resto.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// Testo e' il CSV da leggere, quando non arriva da un nodo a monte.
	Testo string `json:"text"`
	// Separatore, default la virgola. Accetta anche "\t" e ";".
	Separatore string `json:"separator"`
	// Intestazione: se true (default) la prima riga da' i nomi dei campi.
	SenzaIntestazione bool `json:"no_header"`
	// Numeri: converte i valori numerici invece di lasciarli come testo.
	Numeri bool `json:"parse_numbers"`
	// Modo: "iterate" (default) manda le righe una alla volta nel flow;
	// "table" restituisce l'intera tabella in un colpo solo.
	//
	// Servono entrambi e per motivi opposti: un CSV di bersagli va iterato
	// perche' ogni riga e' un lavoro a se'; un CSV di risultati attesi va preso
	// intero, perche' e' il termine di paragone di un confronto unico. Con la
	// sola iterazione, il secondo caso costringerebbe a rimettere insieme le
	// righe a valle con un collect, per poi confrontarle.
	Modo string `json:"mode"`
}

type csvPlugin struct{}

func (csvPlugin) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "csv",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Legge una tabella CSV, scritta nella configurazione o arrivata da un nodo precedente, e fa girare i nodi successivi una volta per riga, con le colonne come campi: per esempio una scansione per ogni host di un inventario. In modo table passa invece la tabella intera.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "text":{"type":"string","format":"textarea","title":"CSV","description":"Lasciare vuoto se il testo arriva da un nodo a monte"},
    "separator":{"type":"string","title":"Separatore","default":","},
    "no_header":{"type":"boolean","title":"Senza intestazione","description":"I campi si chiameranno col0, col1, ...","default":false},
    "parse_numbers":{"type":"boolean","title":"Converti i numeri","default":false},
    "mode":{"type":"string","title":"Modo","enum":["iterate","table"],"default":"iterate","description":"iterate = una riga per giro · table = tutta la tabella in un colpo (per un CSV di attesi)"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "in", Type: plugincontract.TypeAny, Description: "Testo CSV (opzionale se indicato in configurazione)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "out", Type: plugincontract.TypeAny, Description: "Una riga per giro, oppure l'intera tabella nel modo table"},
		},
		UI: plugincontract.ResultUI{Type: "json"},
		Examples: []plugincontract.Example{
			{
				Title:       "Inventario di host da scansionare",
				Description: "Ogni riga diventa un giro, per esempio {\"host\": \"192.0.2.10\", \"ambiente\": \"prod\"}: port-scan, con host_path \"host\", scansiona un host alla volta e collect riunisce i finding in un report unico.",
				Config:      json.RawMessage(`{"text":"host,ambiente\n192.0.2.10,prod\n192.0.2.11,test\nwww.example.com,prod"}`),
				Chain:       []string{"csv", "port-scan", "collect", "markdown-report", "notify"},
			},
			{
				Title:       "Tabella delle porte attese",
				Description: "In modo table il CSV arriva intero sull'ingresso expected di expect, che lo confronta con i result di port-scan raccolti da collect (key host, compare open_csv). Emette drift solo se qualcosa non torna.",
				Config:      json.RawMessage(`{"text":"host,open_csv\n192.0.2.10,\"22,443\"\n192.0.2.11,\"80,443\"","mode":"table"}`),
				Chain:       []string{"csv", "port-scan", "collect", "expect", "alert", "notify"},
			},
			{
				Title:       "Domini separati da punto e virgola",
				Description: "Un export con il ; come separatore: dns-mail, con domain_path \"dominio\", controlla la posta di un dominio per giro e collect riunisce i finding per il report.",
				Config:      json.RawMessage(`{"text":"dominio;owner\nexample.com;team-web\nexample.net;team-mail","separator":";"}`),
				Chain:       []string{"csv", "dns-mail", "collect", "markdown-report"},
			},
		},
		// none: legge il CSV dalla config o dall'ingresso, senza rete né file.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

func separatore(s string) (rune, error) {
	switch s {
	case "":
		return ',', nil
	case "\\t", "\t", "tab":
		return '\t', nil
	}
	r := []rune(s)
	if len(r) != 1 {
		return 0, fmt.Errorf("il separatore deve essere un solo carattere: %q", s)
	}
	return r[0], nil
}

func (csvPlugin) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	testo := cfg.Testo
	if testo == "" {
		if v, ok := xform.SoloValore(in.Data, "in"); ok {
			testo = xform.ToString(v)
		}
	}
	if strings.TrimSpace(testo) == "" {
		return plugincontract.Output{}, fmt.Errorf("nessun CSV da leggere: indicalo in configurazione o collegalo a un nodo a monte")
	}

	sep, err := separatore(cfg.Separatore)
	if err != nil {
		return plugincontract.Output{}, err
	}

	r := csv.NewReader(strings.NewReader(testo))
	r.Comma = sep
	r.TrimLeadingSpace = true
	// Righe con un numero di campi diverso non devono far fallire tutto il file.
	r.FieldsPerRecord = -1

	record, err := r.ReadAll()
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("CSV non leggibile: %w", err)
	}
	if len(record) == 0 {
		return plugincontract.Output{}, fmt.Errorf("il CSV non contiene righe")
	}

	var intestazione []string
	corpo := record
	if !cfg.SenzaIntestazione {
		intestazione = record[0]
		corpo = record[1:]
	}

	righe := make([]any, 0, len(corpo))
	for _, campi := range corpo {
		riga := map[string]any{}
		for i, v := range campi {
			nome := "col" + strconv.Itoa(i)
			if i < len(intestazione) && strings.TrimSpace(intestazione[i]) != "" {
				nome = strings.TrimSpace(intestazione[i])
			}
			riga[nome] = valore(v, cfg.Numeri)
		}
		righe = append(righe, riga)
	}

	render, _ := json.Marshal(map[string]any{"righe": len(righe), "campi": intestazione})

	modo := strings.ToLower(strings.TrimSpace(cfg.Modo))
	switch modo {
	case "", "iterate":
		return plugincontract.Output{
			Items:     righe,
			ItemsPort: "out",
			// Data resta per il riepilogo: i nodi a valle ricevono l'elemento.
			Data:   map[string]any{"conteggio": len(righe)},
			Render: render,
		}, nil
	case "table":
		return plugincontract.Output{
			Data:   map[string]any{"out": righe, "conteggio": len(righe)},
			Render: render,
		}, nil
	default:
		return plugincontract.Output{}, fmt.Errorf("modo %q sconosciuto: usa iterate o table", cfg.Modo)
	}
}

func valore(s string, numeri bool) any {
	if !numeri {
		return s
	}
	if n, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
		return n
	}
	return s
}

func main() { serve.Serve(csvPlugin{}) }
