// http-headers verifica gli header di sicurezza di una pagina web: HSTS, CSP,
// protezione dal clickjacking, nosniff, Referrer-Policy, Permissions-Policy, i
// flag dei cookie, le versioni rivelate da Server e X-Powered-By e il redirect
// da http a https.
//
// La richiesta passa da netguard (niente metadata cloud ne' link-local, anche
// via redirect). Gli errori e il risultato non riportano mai la URL per intero:
// credenziali, query e frammento possono contenere un token.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// URL della pagina. Senza schema si assume https. Vuoto = presa dal dato in
	// ingresso.
	URL string `json:"url"`
	// URLPath estrae la URL da un oggetto in ingresso.
	URLPath string `json:"url_path"`
	// SeguiRedirect: default true, al massimo netguard.MaxRedirect salti. E' un
	// puntatore perche' false e' un valore che si vuole poter chiedere.
	SeguiRedirect *bool `json:"follow_redirects"`
	// TimeoutMs dell'intera richiesta. Default 15000.
	TimeoutMs int `json:"timeout_ms"`
	// TLSNonVerificato accetta certificati non validi: gli header si vogliono
	// leggere anche su un servizio con un certificato scaduto. La validita' del
	// certificato la verifica tls-check.
	TLSNonVerificato bool `json:"insecure_tls"`
	// EmettiRisposte accende la porta responses con la pagina letta (header e
	// corpo), nella stessa forma di web-crawl, da passare a detect.
	EmettiRisposte bool `json:"emit_responses"`
}

const (
	timeoutDefault  = 15 * time.Second
	maxTimeoutMs    = 120000
	maxLunghezzaURL = 4096
	// maxCorpo e' quanto del corpo si legge, e si scarta: serve solo a
	// chiudere la risposta in modo pulito, non a interpretarla.
	maxCorpo = 1 << 20
	// maxHeader limita la dimensione degli header della risposta.
	maxHeader = 256 << 10
	// maxCookie e' quanti cookie si valutano: oltre, e' rumore.
	maxCookie = 50
	// maxValore e' la lunghezza massima di un valore riportato nell'evidenza.
	maxValore = 512
	// seiMesi e' il max-age minimo raccomandato per HSTS, in secondi.
	seiMesi = 15552000
)

const kindHeader = "http-header"

// radiciTLS sono le radici per la verifica dei certificati: nil vuol dire
// quelle di sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool

type httpheaders struct{}

func (httpheaders) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "http-headers",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Controlla gli header di sicurezza di una pagina web (HSTS, CSP, protezione dal clickjacking, nosniff, Referrer-Policy, Permissions-Policy), i flag dei cookie, le versioni rivelate dal server e il redirect da http a https. Non richiede strumenti esterni; emette finding http-header.",
		// net:public e net:private: una GET alla URL della config o
		// dell'ingresso, di cui legge gli header.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "url":{"type":"string","title":"URL","description":"Pagina da verificare. Senza schema si assume https. Vuoto = presa dal nodo a monte"},
    "url_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto, es. url"},
    "follow_redirects":{"type":"boolean","title":"Segui i redirect","default":true,"description":"Al massimo 5. Gli header si valutano sull'ultima risposta"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":15000,"maximum":120000},
    "insecure_tls":{"type":"boolean","title":"Accetta certificati non validi","default":false,"description":"Per leggere gli header anche con un certificato scaduto: la sua validita' la verifica tls-check"},
    "emit_responses":{"type":"boolean","title":"Emetti la risposta","default":false,"description":"Espone la porta responses con la pagina letta (header e corpo), da passare a detect per il ruleset dichiarativo"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "url", Type: plugincontract.TypeAny, Description: "URL da verificare (stringa o oggetto, vedi url_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "headersresult", Description: "Status, redirect, header rilevanti e cookie"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding http-header, uno per header o cookie con un problema"},
			{Name: "responses", Type: "httpresponse", Description: "La pagina letta (con emit_responses): stessa porta di web-crawl, da dare a detect"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "ok", "severity", "detail"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Header di sicurezza di un sito, partendo da http",
				Description: "Partendo dalla URL http il plugin segue i redirect, verifica che portino a https e valuta gli header della pagina finale. remediation-advisor trasforma i finding in un piano di azioni e notify lo invia al team del sito.",
				Config:      json.RawMessage(`{"url":"http://www.example.com/"}`),
				Chain:       []string{"http-headers", "remediation-advisor", "notify"},
			},
			{
				Title:       "Pannello interno con certificato autofirmato",
				Description: "Su un pannello raggiunto per IP con un certificato non valido: insecure_tls permette comunque di leggere gli header (il certificato lo verifica tls-check). finding-filter toglie le eccezioni accettate, come un cookie CSRF senza HttpOnly voluto, e jira-ticket apre un ticket per il resto.",
				Config:      json.RawMessage(`{"url":"https://192.0.2.20:8443/login","insecure_tls":true,"timeout_ms":5000}`),
				Chain:       []string{"http-headers", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Cookie impostati dalla pagina di login, senza seguire i redirect",
				Description: "Molte pagine di login impostano i cookie di sessione nella risposta di redirect: con follow_redirects false si valutano gli header e i cookie proprio di quella risposta, invece che della pagina di arrivo.",
				Config:      json.RawMessage(`{"url":"https://app.example.com/login","follow_redirects":false}`),
				Chain:       []string{"http-headers", "risk-score", "markdown-report"},
			},
			{
				Title:       "Header di tutti i sottodomini di un dominio",
				Description: "subdomain-enum manda un sottodominio per giro: http-headers lo riceve dal nodo a monte (senza schema si assume https) e gira una volta per ciascuno; collect raccoglie i finding e compliance-map li riporta ai controlli dei framework.",
				Config:      json.RawMessage(`{"timeout_ms":10000}`),
				Chain:       []string{"subdomain-enum", "http-headers", "collect", "compliance-map"},
			},
		},
	}
}

func (httpheaders) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return plugincontract.Output{}, fmt.Errorf("timeout_ms %d fuori scala (0-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	grezza, err := risolviURL(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	u, err := NormalizzaURL(grezza)
	if err != nil {
		return plugincontract.Output{}, err
	}
	segui := cfg.SeguiRedirect == nil || *cfg.SeguiRedirect
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}

	res, racc, rc := Verifica(ctx, u, segui, cfg.TLSNonVerificato, timeout, cfg.EmettiRisposte)
	render, _ := json.Marshal(map[string]any{"rows": racc.righe})
	dati := map[string]any{"result": res}
	if rc != nil {
		dati["responses"] = []rispostaCatturata{*rc}
	}
	// Senza risposta non si e' verificato nulla: l'uscita findings resta muta,
	// invece di far credere all'host che i finding precedenti siano risolti.
	if _, errore := res["error"]; !errore {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(racc.findings)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func risolviURL(cfg config, dati map[string]any) (string, error) {
	if u := strings.TrimSpace(cfg.URL); u != "" {
		return u, nil
	}
	v, ok := xform.SoloValore(dati, "url")
	if !ok {
		return "", fmt.Errorf("URL mancante: indicala in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.URLPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	u := strings.TrimSpace(xform.ToString(v))
	if u == "" {
		return "", fmt.Errorf("URL vuota nel dato in ingresso")
	}
	return u, nil
}

var Plugin plugincontract.Plugin = httpheaders{}

func main() { serve.Serve(Plugin) }
