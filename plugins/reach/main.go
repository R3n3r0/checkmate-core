// reach verifica se un dominio e' raggiungibile: risoluzione DNS, connessione
// TCP e, per http/https, la risposta del server e la scadenza del certificato.
//
// Emette su porte diverse a seconda dell'esito — "up" oppure "down" — cosi' il
// flow puo' biforcarsi senza un nodo di condizione in mezzo: il ramo che non
// corrisponde all'esito non viene proprio eseguito.
//
// Le connessioni TCP e HTTP passano da netguard: la rete interna resta
// verificabile, gli endpoint di metadata cloud e il link-local no. Un bersaglio
// bloccato non fa fallire il nodo: esce su "down" con il motivo nel dettaglio.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Dominio o URL da verificare. Vuoto = preso dal dato in ingresso.
	Target string `json:"target"`
	// TargetPath lo estrae da un oggetto in ingresso (es. la riga di un CSV).
	TargetPath string `json:"target_path"`
	// Modo: dns (risolve e basta) | tcp (risolve e connette) | http (default,
	// risolve, connette e interroga).
	Modo string `json:"mode"`
	// Porta per il modo tcp. Default 443 se lo schema e' https, 80 altrimenti.
	Porta int `json:"port"`
	// StatusAttesi rende "raggiungibile" solo alcune risposte HTTP. Vuoto =
	// qualunque risposta va bene (il server ha risposto: e' raggiungibile).
	StatusAttesi []int `json:"expect_status"`
	// TimeoutMs complessivo. Default 8000.
	TimeoutMs int `json:"timeout_ms"`
	// SeguiRedirect: default true.
	NonSeguireRedirect bool `json:"no_redirect"`
	// TLSNonVerificato accetta certificati non validi. Il controllo di scadenza
	// continua a funzionare: serve proprio a scoprire i certificati scaduti.
	TLSNonVerificato bool `json:"insecure_tls"`
}

type reach struct{}

func (reach) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "reach",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryHealthcheck,
		Description: "Verifica che un sito o un servizio risponda: risoluzione DNS, connessione TCP o richiesta HTTP(S) con gli status attesi, con latenza e giorni alla scadenza del certificato. Esce su up o su down, così il flow si dirama. Non richiede strumenti esterni e non emette finding.",
		// Una risoluzione, una connessione o una richiesta verso il bersaglio della
		// config o del nodo a monte, anche interno.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "target":{"type":"string","title":"Dominio o URL","description":"Vuoto = preso dal nodo a monte"},
    "target_path":{"type":"string","title":"Dominio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. domain"},
    "mode":{"type":"string","title":"Modo","enum":["http","tcp","dns"],"default":"http"},
    "port":{"type":"integer","title":"Porta (modo tcp)","description":"Default 443 per https, 80 altrimenti"},
    "expect_status":{"type":"array","title":"Status HTTP accettati","items":{"type":"integer"},"description":"Vuoto = basta che il server risponda"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":8000},
    "no_redirect":{"type":"boolean","title":"Non seguire i redirect","default":false},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false,"description":"La scadenza viene comunque riportata"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "target", Type: plugincontract.TypeAny, Description: "Dominio da verificare (stringa o oggetto, vedi target_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "reachresult", Description: "Esito completo, emesso sempre"},
			{Name: "up", Type: "reachresult", Description: "Emesso solo se raggiungibile"},
			{Name: "down", Type: "reachresult", Description: "Emesso solo se NON raggiungibile"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"target", "reachable", "status", "latency_ms", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Sito che deve rispondere 200, con avviso se è giù",
				Description: "Un controllo periodico di disponibilità: solo uno status 200 conta come raggiungibile, un 500 o un timeout escono su down. Collega down ad alert e notify: l'avviso parte solo quando il sito non va.",
				Config:      json.RawMessage(`{"target":"https://www.example.com/","expect_status":[200],"timeout_ms":5000}`),
				Chain:       []string{"reach", "alert", "notify"},
			},
			{
				Title:       "Porta di un servizio interno",
				Description: "In modo tcp non si manda nessuna richiesta: basta che la porta accetti la connessione. Utile per database e servizi non HTTP; template compone il messaggio con host, porta e motivo dell'errore.",
				Config:      json.RawMessage(`{"target":"db.example.com","mode":"tcp","port":5432,"timeout_ms":3000}`),
				Chain:       []string{"reach", "template", "notify"},
			},
			{
				Title:       "Elenco di domini: certificato solo per quelli che rispondono",
				Description: "Un csv con colonna domain manda i domini uno alla volta. Chi risponde esce su up e passa a tls-check, che legge il campo host del risultato; i domini giù non vengono analizzati oltre.",
				Config:      json.RawMessage(`{"target_path":"domain","mode":"http"}`),
				Chain:       []string{"csv", "reach", "tls-check", "collect", "markdown-report"},
			},
		},
	}
}

func (reach) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	target, err := risolviTarget(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	modo := strings.ToLower(strings.TrimSpace(cfg.Modo))
	if modo == "" {
		modo = "http"
	}

	res := Verifica(ctx, cfg, target, modo)

	righe := []map[string]any{{
		"target": res["target"], "reachable": res["reachable"], "status": res["status"],
		"latency_ms": res["latency_ms"], "detail": res["detail"],
	}}
	render, _ := json.Marshal(map[string]any{"rows": righe})

	dati := map[string]any{"result": res}
	// Un solo ramo si accende: l'engine non esegue i nodi a valle di una porta
	// che non ha emesso.
	if res["reachable"] == true {
		dati["up"] = res
	} else {
		dati["down"] = res
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func main() { serve.Serve(reach{}) }
