package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"time"
)

type config struct {
	// URL del repository git (https). Vuoto = dal nodo a monte.
	RepoURL string `json:"repo_url"`
	// SorgentePath e' il campo da cui leggere la URL se in ingresso arriva
	// un oggetto (repo_url se vuoto).
	SorgentePath string `json:"source_path"`
	// Asset sostituisce l'asset dei finding (default la URL senza .git).
	Asset string `json:"asset"`
	// Branch o Tag: al massimo uno. Vuoto = il branch di default.
	Branch string `json:"branch"`
	Tag    string `json:"tag"`
	// Storia e' il numero di commit analizzati per i segreti (1 = solo HEAD).
	Storia int `json:"history_depth"`

	// Segreti, SAST e Pacchetti scelgono i controlli. SAST richiede opengrep
	// nel rootfs.
	Segreti   *bool `json:"secrets"`
	SAST      bool  `json:"sast"`
	Pacchetti *bool `json:"packages"`
	// RegoleIncluse usa le regole SAST embedded (default true).
	RegoleIncluse *bool `json:"builtin_rules"`
	// DirRegole e' una cartella di regole opengrep montata dall'operatore
	// nel rootfs del plugin (percorso assoluto).
	DirRegole string `json:"sast_rules_dir"`
	// Rispetta le soppressioni scritte nel repository.
	Soppressioni bool `json:"honor_suppressions"`
	// Esclusioni sono glob sui percorsi del repository da non analizzare.
	Esclusioni []string `json:"exclude_paths"`
	// IncludiDev tiene le dipendenze di sviluppo dei lockfile.
	IncludiDev bool `json:"include_dev"`
	// MinGravita scarta i finding sotto la soglia.
	MinGravita string `json:"min_severity"`

	// TokenEnv e' il NOME della variabile d'ambiente con il token del
	// repository privato (da elencare in PLUGIN_ENV_ALLOW).
	TokenEnv string `json:"token_env"`
	// TipoToken: github (utente x-access-token), gitlab (oauth2) o basic
	// (utente in token_user).
	TipoToken  string `json:"token_kind"`
	UtenteBase string `json:"token_user"`
	// HostToken e' l'host a cui il token puo' andare. Vuoto = quello di
	// repo_url; obbligatorio con la sorgente dal nodo a monte.
	HostToken string `json:"token_host"`

	MaxScaricoMB int `json:"max_download_mb"`
	MaxFile      int `json:"max_files"`
	MaxFileKB    int `json:"max_file_kb"`
	MaxFinding   int `json:"max_findings"`
	MaxPacchetti int `json:"max_packages"`
	TimeoutMs    int `json:"timeout_ms"`
}

// impostazioni e' la config validata, con i default applicati.
type impostazioni struct {
	config
	segreti, pacchetti, regoleIncluse bool
	soglia                            int
	timeout                           time.Duration
}

type repoScan struct{}

func (repoScan) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "repo-scan",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Clona via netguard un repository git (shallow, senza checkout né hook) e cerca con Betterleaks i segreti in HEAD e nella storia recente, con impronta secretmask; SAST facoltativo con opengrep e regole locali; pacchetti dei lockfile per osv-lookup. Finding code-secret e sast.",
		Requires:    []string{"betterleaks"},
		// Clona repo_url, che può essere un server git interno, con il token da
		// token_env; betterleaks gira in locale sul clone.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectSecrets},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "repo_url":{"type":"string","title":"Repository","description":"https://host/organizzazione/progetto(.git). Vuoto = dal nodo a monte"},
    "source_path":{"type":"string","title":"URL dal dato","description":"Campo da cui leggerla se in ingresso arriva un oggetto (default repo_url)"},
    "asset":{"type":"string","title":"Asset","description":"Vuoto = la URL del repository senza .git"},
    "branch":{"type":"string","title":"Branch","description":"Vuoto = il branch di default"},
    "tag":{"type":"string","title":"Tag"},
    "history_depth":{"type":"integer","title":"Commit di storia","default":50,"minimum":1,"maximum":1000,"description":"Commit analizzati per i segreti, dal più recente (1 = solo HEAD)"},
    "secrets":{"type":"boolean","title":"Segreti (Betterleaks)","default":true},
    "sast":{"type":"boolean","title":"SAST (opengrep)","default":false,"description":"Richiede opengrep nel rootfs del plugin (immagine con --build-arg OPENGREP=1)"},
    "packages":{"type":"boolean","title":"Pacchetti dei lockfile","default":true},
    "builtin_rules":{"type":"boolean","title":"Regole SAST incluse","default":true,"description":"Le regole scritte per checkmate. Le regole del Semgrep Registry non sono incluse (licenza)"},
    "sast_rules_dir":{"type":"string","title":"Cartella di regole opengrep","description":"Percorso assoluto nel rootfs del plugin, montato dall'operatore"},
    "honor_suppressions":{"type":"boolean","title":"Rispetta le soppressioni del repository","default":false,"description":"File .gitleaksignore, .betterleaksignore, .semgrepignore e commenti gitleaks:allow e nosemgrep"},
    "exclude_paths":{"type":"array","title":"Percorsi esclusi","items":{"type":"string"},"maxItems":50,"description":"Glob sui percorsi del repository, es. vendor/*, *.min.js"},
    "include_dev":{"type":"boolean","title":"Dipendenze di sviluppo","default":false},
    "min_severity":{"type":"string","title":"Gravità minima","enum":["","low","medium","high","critical"],"default":""},
    "token_env":{"type":"string","title":"Variabile del token","description":"Nome della variabile d'ambiente (da autorizzare in PLUGIN_ENV_ALLOW), mai il valore"},
    "token_kind":{"type":"string","title":"Tipo di token","enum":["","github","gitlab","basic"],"default":""},
    "token_user":{"type":"string","title":"Utente (basic)","description":"Solo con token_kind basic"},
    "token_host":{"type":"string","title":"Host del token","description":"Host a cui va il token, es. github.com. Vuoto = quello di repo_url; obbligatorio con la sorgente dal nodo a monte"},
    "max_download_mb":{"type":"integer","title":"Massimo scaricato (MiB)","default":200,"minimum":1,"maximum":2048},
    "max_files":{"type":"integer","title":"Massimo file analizzati","default":20000,"minimum":1,"maximum":100000},
    "max_file_kb":{"type":"integer","title":"Dimensione massima di un file (KiB)","default":1024,"minimum":1,"maximum":16384},
    "max_findings":{"type":"integer","title":"Massimo finding","default":5000,"minimum":1,"maximum":10000},
    "max_packages":{"type":"integer","title":"Massimo pacchetti","default":10000,"minimum":1,"maximum":50000},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1,"maximum":540000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "source", Type: plugincontract.TypeAny, Description: "URL del repository (stringa, o oggetto con repo_url, vedi source_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "Repository, commit, file analizzati e saltati, controlli eseguiti, conteggi, avvisi"},
			{Name: "issues", Type: plugincontract.TypeAny, Description: "Una riga per segreto o risultato SAST: tipo, regola, file, riga, gravità, se è in HEAD"},
			{Name: "packages", Type: "inventory", Description: "Pacchetti dei lockfile di HEAD con nome, versione, ecosistema, purl e file: l'ingresso di osv-lookup"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding code-secret e sast"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"kind", "rule", "file", "line", "severity", "in_head", "title"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Segreti nel repository e nel bundle pubblico",
				Description: "repo-scan cerca i segreti negli ultimi 50 commit di un repository pubblico e js-secrets nel JavaScript del sito: finding-correlate lega lo stesso segreto (stessa impronta secretmask) trovato in tutti e due, segno che è arrivato in produzione.",
				Config:      json.RawMessage(`{"repo_url":"https://github.com/example/shop","history_depth":50}`),
				Chain:       []string{"repo-scan", "js-secrets", "finding-correlate", "notify"},
			},
			{
				Title:       "Dipendenze di un repository privato verso osv-lookup",
				Description: "Il token arriva da una variabile d'ambiente e va solo a gitlab.example.com. Solo i lockfile di HEAD, senza segreti: l'uscita packages va a osv-lookup e vuln-priority-intel decide la priorità.",
				Config:      json.RawMessage(`{"repo_url":"https://gitlab.example.com/platform/api.git","branch":"main","secrets":false,"token_env":"GITLAB_REPO_TOKEN","token_kind":"gitlab"}`),
				Chain:       []string{"repo-scan", "osv-lookup", "vuln-priority-intel"},
			},
			{
				Title:       "SAST con le regole montate dall'operatore",
				Description: "Con opengrep nell'immagine e un pack di regole con licenza adatta montato in /opt/rules, oltre alle regole incluse; restano i risultati medium e superiori, fuori da vendor/ e dai file minificati.",
				Config:      json.RawMessage(`{"repo_url":"https://github.com/example/api","sast":true,"sast_rules_dir":"/opt/rules","min_severity":"medium","exclude_paths":["vendor/*","*.min.js"],"history_depth":1}`),
				Chain:       []string{"repo-scan", "finding-filter", "github-issue"},
			},
			{
				Title:       "Elenco di repository da un CSV",
				Description: "Un csv con colonna repo fa girare il nodo una volta per repository (source_path \"repo\"); collect riunisce i finding in un report unico.",
				Config:      json.RawMessage(`{"source_path":"repo","history_depth":20,"timeout_ms":240000}`),
				Chain:       []string{"csv", "repo-scan", "collect", "markdown-report"},
			},
		},
	}
}
