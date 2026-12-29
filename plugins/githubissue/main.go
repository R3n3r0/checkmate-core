// githubissue (github-issue) apre o aggiorna issue GitHub a partire dai
// finding di un run: uno per finding, senza doppioni fra un run e l'altro.
// Funziona con github.com e con GitHub Enterprise Server (base_url).
//
// Deduplicazione: ogni issue porta l'etichetta checkmate-<impronta[:16]> e,
// nel corpo, un marcatore nascosto <!-- checkmate:fingerprint=<impronta> -->.
// Per default si cerca l'etichetta (API issues, precisa e immediata); in
// alternativa il marcatore con l'API di ricerca, che pero' ha limiti di
// richieste stretti e indicizza con ritardo. L'etichetta checkmate-sev-*
// ricorda la gravita' con cui l'issue e' stato scritto: si scrive solo
// quando cambia.
//
// Chiudere un issue quando il finding sparisce non e' possibile da qui: il
// nodo riceve i finding presenti, non quelli risolti.
//
// Il token si indica per NOME di variabile d'ambiente, da elencare in
// PLUGIN_ENV_ALLOW. Tutto passa da netguard. GitLab non e' supportato.
//
// Il nodo non emette un'uscita "findings": l'host attribuisce i finding al
// nodo che li emette, e un nodo di consegna non deve poterli risolvere.
package main

import (
	"encoding/json"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/consegna"
)

const versione = "0.1.0"

// EnvHostAmmessi e' la variabile con cui l'operatore limita gli host GitHub.
const EnvHostAmmessi = "GITHUB_ISSUE_ALLOWED_HOSTS"

const baseDefault = "https://api.github.com"

type config struct {
	BaseURL  string `json:"base_url"`
	Owner    string `json:"owner"`
	Repo     string `json:"repo"`
	TokenEnv string `json:"token_env"`

	Soglia     string         `json:"min_severity"`
	Etichette  consegna.Lista `json:"labels"`
	Dedupe     string         `json:"dedupe"`
	SeEsiste   string         `json:"on_existing"`
	SeChiuso   string         `json:"on_closed"`
	SuTitolo   bool           `json:"update_on_title_change"`
	MaxIssue   int            `json:"max_issues"`
	MaxFinding int            `json:"max_findings"`
	DryRun     bool           `json:"dry_run"`

	PermettiHTTP  bool   `json:"allow_insecure_http"`
	CAFile        string `json:"ca_file"`
	ServerName    string `json:"server_name"`
	SaltaVerifica bool   `json:"insecure_skip_verify"`
	Ritenti       *int   `json:"retries"`
	TimeoutMs     int    `json:"timeout_ms"`
}

const (
	maxIssueDefault   = 20
	maxIssueMassimo   = 200
	maxFindingDefault = 200
	maxFindingMassimo = 2000
	ritentiDefault    = 2
	ritentiMassimo    = 5
	timeoutDefault    = 2 * time.Minute
	timeoutMassimo    = 5 * time.Minute
	maxEtichette      = 20
)

var nomeRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

type githubissue struct{}

func (githubissue) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "github-issue",
		Version:     versione,
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryAlert,
		Description: "Apre o aggiorna un issue su GitHub (anche Enterprise) per ogni finding sopra una soglia di gravità, senza doppioni fra un'esecuzione e l'altra. Serve un token in una variabile d'ambiente. Ha un tetto di issue per esecuzione e una modalità di prova che non scrive nulla.",
		// net:private perché base_url può essere un GitHub Enterprise interno;
		// writes:external: apre, commenta e riapre issue; secrets: token_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectWritesExternal, plugincontract.EffectSecrets},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "base_url":{"type":"string","title":"URL dell'API","default":"https://api.github.com","description":"Enterprise Server: https://github.azienda.it/api/v3"},
    "owner":{"type":"string","title":"Proprietario (utente o organizzazione)"},
    "repo":{"type":"string","title":"Repository"},
    "token_env":{"type":"string","title":"Token da variabile d'ambiente","description":"Nome della variabile, es. GITHUB_ISSUE_TOKEN. Va elencata in PLUGIN_ENV_ALLOW"},
    "min_severity":{"type":"string","title":"Gravita' minima","enum":["info","low","medium","high","critical"],"default":"medium"},
    "labels":{"type":"array","items":{"type":"string"},"title":"Etichette aggiuntive"},
    "dedupe":{"type":"string","title":"Deduplica per","enum":["label","marker"],"default":"label","description":"marker usa l'API di ricerca: piu' lenta e con limiti stretti"},
    "on_existing":{"type":"string","title":"Issue gia' aperto","enum":["update","comment","skip"],"default":"update","description":"Si scrive solo se la gravita' (o, con update_on_title_change, il titolo) e' cambiata"},
    "update_on_title_change":{"type":"boolean","title":"Aggiorna anche se cambia il titolo","default":false},
    "on_closed":{"type":"string","title":"Issue gia' chiuso","enum":["skip","reopen","create"],"default":"skip"},
    "max_issues":{"type":"integer","title":"Massimo scritture per esecuzione","default":20,"maximum":200},
    "max_findings":{"type":"integer","title":"Massimo finding esaminati","default":200,"maximum":2000,"description":"Ognuno costa una richiesta di ricerca"},
    "dry_run":{"type":"boolean","title":"Prova senza scrivere","default":false,"description":"Cerca gli issue esistenti ma non crea ne' modifica nulla"},
    "allow_insecure_http":{"type":"boolean","title":"Permetti http (solo laboratorio)","default":false},
    "ca_file":{"type":"string","title":"File CA (PEM)","description":"Percorso assoluto, interno al rootfs del plugin"},
    "server_name":{"type":"string","title":"Nome del server TLS"},
    "insecure_skip_verify":{"type":"boolean","title":"Non verificare il certificato (solo laboratorio)","default":false},
    "retries":{"type":"integer","title":"Ritentativi su 429/5xx","default":2,"maximum":5},
    "timeout_ms":{"type":"integer","title":"Timeout complessivo (ms)","default":120000,"maximum":300000}
  },
  "required":["owner","repo","token_env"]
}`),
		Inputs: []plugincontract.Port{
			{Name: "findings", Type: plugincontract.TypeFindings, Description: "Lista di finding (anche da collect)", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "issues", Type: plugincontract.TypeAny, Description: "Un elemento per finding: azione (created, updated, commented, reopened, unchanged, skipped, error, would_*) e numero dell'issue"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Conteggi per azione"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"action", "issue", "severity", "asset", "title", "reason"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Prima prova senza scrivere",
				Description: "Con dry_run il nodo cerca gli issue esistenti e riporta would_create o would_update, senza toccare il repository: utile per controllare soglia e volumi prima di attivarlo. Il token sta in GITHUB_ISSUE_TOKEN, elencata in PLUGIN_ENV_ALLOW.",
				Config:      json.RawMessage(`{"owner":"example-org","repo":"security-findings","token_env":"GITHUB_ISSUE_TOKEN","dry_run":true}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "github-issue"},
			},
			{
				Title:       "Solo high e critical, con etichette",
				Description: "Dopo le eccezioni di finding-filter, un issue per finding high o critical con le etichette security e vuln-scan. Se l'issue esiste già si aggiunge un commento invece di riscriverlo.",
				Config:      json.RawMessage(`{"owner":"example-org","repo":"infra","token_env":"GITHUB_ISSUE_TOKEN","min_severity":"high","labels":["security","vuln-scan"],"on_existing":"comment"}`),
				Chain:       []string{"tls-check", "finding-filter", "github-issue"},
			},
			{
				Title:       "GitHub Enterprise Server",
				Description: "API dell'istanza aziendale, al massimo 10 scritture per run; un problema che ritorna riapre l'issue chiuso invece di crearne uno nuovo.",
				Config:      json.RawMessage(`{"base_url":"https://github.example.com/api/v3","owner":"sec","repo":"findings","token_env":"GHE_ISSUE_TOKEN","on_closed":"reopen","max_issues":10}`),
				Chain:       []string{"subdomain-enum", "http-headers", "collect", "github-issue"},
			},
		},
	}
}

func main() { serve.Serve(githubissue{}) }
