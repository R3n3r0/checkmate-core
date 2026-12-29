package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

type config struct {
	// Target e' la URL (http/https) o l'host[:porta] da verificare. Vuoto =
	// preso dal nodo a monte.
	Target     string `json:"target"`
	TargetPath string `json:"target_path"`
	// Severities filtra i template per gravita' (-severity). Vuoto = tutte.
	Severities []string `json:"severities"`
	// Tags limita ai template con almeno uno di questi tag (-tags).
	Tags []string `json:"tags"`
	// ExcludeTags si somma alle esclusioni fisse (-exclude-tags).
	ExcludeTags []string `json:"exclude_tags"`
	// TemplateIDs e ExcludeIDs scelgono o tolgono template per id.
	TemplateIDs []string `json:"template_ids"`
	ExcludeIDs  []string `json:"exclude_template_ids"`
	// Templates sono sottodirectory o file della directory dei template
	// (http/cves/2024, http/exposures). Vuoto = tutta la directory.
	Templates []string `json:"templates"`
	// RateLimit sono le richieste al secondo (-rate-limit). Default 50.
	RateLimit int `json:"rate_limit"`
	// Concurrency e' il numero di template in parallelo. Default 10.
	Concurrency int `json:"concurrency"`
	// RequestTimeoutS e' il timeout di una richiesta, in secondi. Default 10.
	RequestTimeoutS int `json:"request_timeout_s"`
	// Retries e' un puntatore perche' 0 ritentativi e' un valore da poter
	// chiedere, diverso da "non impostato" (che vale 1).
	Retries *int `json:"retries"`
	// FollowRedirects lascia ai template che lo chiedono di seguire i
	// redirect. Default no (-disable-redirects): un redirect porta nuclei
	// verso host che nessuno ha indicato nel workflow. Con gli ambiti in
	// applica non vale (redirectNegati).
	FollowRedirects bool `json:"follow_redirects"`
	// CVEFindings emette anche un finding cve per ogni CVE dei template con
	// riscontro. Default si'.
	CVEFindings *bool `json:"cve_findings"`
	// IncludeExtracted mette in evidence i valori estratti dai template. Default
	// no: i template di esposizione estraggono proprio i segreti esposti.
	IncludeExtracted bool `json:"include_extracted"`
	// TimeoutMs limita l'intera esecuzione. Default 300000, massimo 540000.
	TimeoutMs int `json:"timeout_ms"`
	// NetguardProxy manda le richieste HTTP di nuclei nel proxy netguard
	// dell'esecuzione (-proxy). Default no: i template network, ssl e dns non
	// passano da un proxy HTTP, e il controllo preventivo resta l'unico per
	// loro. Con NETGUARD_BLOCK_PRIVATE il proxy non si usa: nuclei applica gia'
	// -restrict-local-network-access, che riguarda anche la connessione al
	// proxy su loopback.
	NetguardProxy bool `json:"netguard_proxy"`
}

type nucleiscan struct{}

func (nucleiscan) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "nuclei-scan",
		Version:     "0.2.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryWebAppScan,
		Description: "Verifica una URL o un host con i template di nuclei: vulnerabilità note, esposizioni, configurazioni errate. Senza OAST, codice, browser, fuzzing né tentativi di login. Richiede nuclei e i template nel rootfs; finding web-vuln per riscontro e cve per kev-check ed epss-score.",
		Requires:    []string{"nuclei"},
		// net:public e net:private: nuclei va verso il target della config;
		// intrusive perché i template mandano molte richieste attive.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		// RawNetwork: nuclei apre le connessioni da sé. Il proxy netguard
		// copre solo l'HTTP e solo con netguard_proxy (default no); i
		// template network, ssl e dns e le sue query ai resolver non ci
		// passano mai.
		RawNetwork: true,
		// L'host avvia il proxy a ogni esecuzione; nuclei lo usa solo con
		// netguard_proxy.
		NetguardProxy: true,
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "target":{"type":"string","title":"Bersaglio","description":"URL http/https o host[:porta]. Vuoto = preso dal nodo a monte"},
    "target_path":{"type":"string","title":"Bersaglio dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. url"},
    "severities":{"type":"array","title":"Gravità","items":{"type":"string","enum":["info","low","medium","high","critical","unknown"]},"description":"Solo i template di queste gravità. Vuoto = tutte"},
    "tags":{"type":"array","title":"Tag","items":{"type":"string"},"description":"Solo i template con uno di questi tag, es. cve, exposure, misconfig"},
    "exclude_tags":{"type":"array","title":"Tag esclusi","items":{"type":"string"},"description":"In aggiunta a quelli esclusi sempre (fuzz, code, headless, dos, intrusive, default-login, brute-force, oast)"},
    "template_ids":{"type":"array","title":"Id dei template","items":{"type":"string"},"description":"Solo questi template, es. CVE-2021-41773"},
    "exclude_template_ids":{"type":"array","title":"Id esclusi","items":{"type":"string"}},
    "templates":{"type":"array","title":"Directory dei template","items":{"type":"string"},"description":"Percorsi relativi alla directory dei template, es. http/cves/2024. Vuoto = tutti"},
    "rate_limit":{"type":"integer","title":"Richieste al secondo (1-500)","default":50},
    "concurrency":{"type":"integer","title":"Template in parallelo (1-50)","default":10},
    "request_timeout_s":{"type":"integer","title":"Timeout di una richiesta (s, 1-60)","default":10},
    "retries":{"type":"integer","title":"Ritentativi (0-3)","default":1},
    "follow_redirects":{"type":"boolean","title":"Segui i redirect","default":false,"description":"Lascia ai template che lo chiedono di seguire i redirect, anche verso altri host. Ignorato con gli ambiti autorizzati del team in applica"},
    "cve_findings":{"type":"boolean","title":"Finding cve","default":true,"description":"Un finding cve per ogni CVE dei template con riscontro, per kev-check ed epss-score"},
    "include_extracted":{"type":"boolean","title":"Valori estratti in evidence","default":false,"description":"Possono contenere i segreti esposti dal sito"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000},
    "netguard_proxy":{"type":"boolean","title":"Richieste HTTP nel proxy netguard","default":false,"description":"Ogni connessione HTTP di nuclei, redirect compresi, è controllata da netguard sull'indirizzo risolto. Non vale per i template network, ssl e dns"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "target", Type: plugincontract.TypeAny, Description: "URL o host da verificare (stringa o oggetto, vedi target_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "Bersaglio, raggiungibilità, conteggi per gravità, durata, avvisi"},
			{Name: "matches", Type: plugincontract.TypeAny, Description: "Una riga per template con riscontro: gravità, id, nome, matcher, URL, CVE"},
			{Name: "cves", Type: plugincontract.TypeAny, Description: "Gli identificativi CVE dei template con riscontro"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding web-vuln per template e matcher, cve per le CVE dichiarate. Assente se il bersaglio non risponde o nuclei non termina"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"severity", "template_id", "name", "matcher", "matched_at", "cve"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "CVE note di un sito, arricchite con KEV ed EPSS",
				Description: "Solo i template con tag cve, di gravità media o superiore. I finding cve vanno a kev-check, che porta a critical le CVE sfruttate attivamente, e a epss-score; notify consegna il risultato.",
				Config:      json.RawMessage(`{"target":"https://app.example.com","tags":["cve"],"severities":["medium","high","critical"],"timeout_ms":300000}`),
				Chain:       []string{"nuclei-scan", "kev-check", "epss-score", "notify"},
			},
			{
				Title:       "Esposizioni e configurazioni errate, con un ticket",
				Description: "File e pannelli esposti, configurazioni errate, a ritmo contenuto (20 richieste al secondo, 5 template in parallelo) per un sito di produzione. finding-filter toglie le eccezioni accettate e jira-ticket apre un ticket per il resto.",
				Config:      json.RawMessage(`{"target":"https://intranet.example.com","tags":["exposure","misconfig"],"severities":["low","medium","high","critical"],"rate_limit":20,"concurrency":5}`),
				Chain:       []string{"nuclei-scan", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Solo alcune directory di template su un servizio interno",
				Description: "I template delle CVE del 2024 e delle configurazioni esposte, su un servizio raggiunto per IP e porta. I finding vanno a risk-score e a remediation-advisor per il piano di rimedio.",
				Config:      json.RawMessage(`{"target":"http://192.0.2.30:8080","templates":["http/cves/2024","http/exposures/configs"],"severities":["high","critical"]}`),
				Chain:       []string{"nuclei-scan", "risk-score", "remediation-advisor"},
			},
			{
				Title:       "Redirect seguiti, ma dentro netguard",
				Description: "Con follow_redirects nuclei segue i redirect dei template anche verso altri host: con netguard_proxy ogni richiesta HTTP passa dal proxy netguard dell'host, e un redirect verso i metadata cloud viene rifiutato sulla connessione. Le esposizioni trovate vanno a finding-filter e a notify.",
				Config:      json.RawMessage(`{"target":"https://portal.example.com","tags":["exposure","misconfig"],"follow_redirects":true,"netguard_proxy":true}`),
				Chain:       []string{"nuclei-scan", "finding-filter", "notify"},
			},
			{
				Title:       "Tutti i sottodomini, solo le gravità alte",
				Description: "Senza target il bersaglio arriva da subdomain-enum, un sottodominio per giro; nuclei-scan prova http e https di ciascuno. collect raccoglie i finding e markdown-report ne fa un rapporto unico.",
				Config:      json.RawMessage(`{"severities":["high","critical"],"rate_limit":30,"timeout_ms":240000}`),
				Chain:       []string{"subdomain-enum", "nuclei-scan", "collect", "markdown-report"},
			},
		},
	}
}
