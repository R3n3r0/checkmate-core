// remediationpr (remediation-pr) propone le correzioni come pull request in
// bozza su GitHub (anche Enterprise) o merge request in bozza su GitLab: il
// bump di una dipendenza vulnerabile nel manifest (go.mod, package.json,
// requirements*.txt, pom.xml) e le patch dell'infrastruttura come codice da
// un piccolo insieme di modelli revisionati (modelli.json). Non fa mai
// merge.
//
// Lavora in due tempi, separati da approval-gate@builtin:
//
//   - dry_run (il default): legge i finding a monte (package-vuln di
//     osv-lookup, iac-misconfig di iac-scan), legge i manifest dal
//     repository e calcola il piano, cioe' ogni PR con il ramo, il file e le
//     righe esatte da cambiare (prima e dopo). Non scrive nulla. Il piano
//     esce su plan, da collegare all'ingresso di approval-gate;
//   - apply: riceve il piano approvato sulla porta plan, che ha
//     RequiresApproval: l'host accetta su quella porta solo cio' che esce
//     dall'uscita approved di approval-gate, e rifiuta il workflow che la
//     collega altrove. Il nodo apre esattamente le PR del piano, senza
//     ricalcolarle: cio' che si apre e' cio' che una persona ha visto.
//
// Il piano porta un digest sha256 del suo contenuto: un piano modificato
// dopo l'approvazione viene rifiutato. Repository, provider e URL di base
// del piano devono essere quelli della config, e in apply il repository deve
// stare nella lista dell'operatore (REMEDIATION_PR_ALLOWED_REPOS): il token
// e' fine-grained, ma la lista impedisce che un workflow lo usi su un altro
// repository a cui il token arriva.
//
// Solo bump di patch e minor (con la major 0 anche la minor e' una
// rottura). I lockfile non si rigenerano senza il package manager: lo fa la
// CI, e la PR lo dichiara. Al massimo max_prs per esecuzione; il ramo deriva
// dal contenuto della correzione, e un ramo che esiste gia' non si
// riapre.
//
// Il token si indica per NOME di variabile d'ambiente, da elencare in
// PLUGIN_ENV_ALLOW. Tutto passa da netguard. Il nodo non emette un'uscita
// "findings".
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/consegna"
)

const versione = "0.1.0"

// Variabili con cui l'operatore limita host e repository.
const (
	EnvHostAmmessi = "REMEDIATION_PR_ALLOWED_HOSTS"
	EnvRepoAmmessi = "REMEDIATION_PR_ALLOWED_REPOS"
)

const (
	modoDryRun = "dry_run"
	modoApply  = "apply"

	provGitHub = "github"
	provGitLab = "gitlab"
)

var baseDefault = map[string]string{provGitHub: "https://api.github.com", provGitLab: "https://gitlab.com/api/v4"}

// manifestDefault sono i manifest cercati se la config non li indica.
var manifestDefault = []string{"go.mod", "package.json", "requirements.txt", "pom.xml"}

const (
	maxPRDefault      = 5
	maxPRMassimo      = 20
	maxManifest       = 20
	maxEtichette      = 10
	ritentiDefault    = 2
	ritentiMassimo    = 5
	timeoutDefault    = 2 * time.Minute
	timeoutMassimo    = 5 * time.Minute
	prefissoDefault   = "checkmate/fix-"
	maxFindingVisti   = 2000
	maxFindingPerVoce = 50
)

type config struct {
	Modo       string         `json:"mode"`
	Provider   string         `json:"provider"`
	BaseURL    string         `json:"base_url"`
	Repo       string         `json:"repo"`
	RamoBase   string         `json:"base_branch"`
	TokenEnv   string         `json:"token_env"`
	Manifest   consegna.Lista `json:"manifests"`
	ModelliIaC *bool          `json:"iac_templates"`
	Asset      string         `json:"asset"`
	Soglia     string         `json:"min_severity"`
	MaxPR      int            `json:"max_prs"`
	Prefisso   string         `json:"branch_prefix"`
	Etichette  consegna.Lista `json:"labels"`

	PermettiHTTP  bool   `json:"allow_insecure_http"`
	CAFile        string `json:"ca_file"`
	ServerName    string `json:"server_name"`
	SaltaVerifica bool   `json:"insecure_skip_verify"`
	Ritenti       *int   `json:"retries"`
	TimeoutMs     int    `json:"timeout_ms"`
}

type remediationPR struct{}

func (remediationPR) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "remediation-pr",
		Version:     versione,
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryAlert,
		Description: "Propone le correzioni come PR in bozza su GitHub o GitLab: bump patch/minor nei manifest (go.mod, package.json, requirements, pom) e patch IaC da modelli revisionati. In dry_run calcola il piano; in apply apre solo il piano approvato da approval-gate. Mai merge.",
		// Apre branch e PR su GitHub o GitLab, anche enterprise da base_url, con
		// il token da token_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectWritesExternal, plugincontract.EffectSecrets},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "mode":{"type":"string","title":"Modalità","enum":["dry_run","apply"],"default":"dry_run","description":"dry_run calcola il piano dai finding senza scrivere; apply apre le PR del piano arrivato da approval-gate"},
    "provider":{"type":"string","title":"Provider","enum":["github","gitlab"]},
    "base_url":{"type":"string","title":"URL dell'API","description":"Default https://api.github.com o https://gitlab.com/api/v4. Enterprise: https://github.azienda.it/api/v3"},
    "repo":{"type":"string","title":"Repository","description":"owner/nome su GitHub, gruppo/sottogruppo/progetto su GitLab"},
    "base_branch":{"type":"string","title":"Branch di destinazione","description":"Vuoto = il branch di default del repository"},
    "token_env":{"type":"string","title":"Token da variabile d'ambiente","description":"Nome della variabile, es. REMEDIATION_PR_TOKEN. Va elencata in PLUGIN_ENV_ALLOW. Token fine-grained limitato al repository"},
    "manifests":{"type":"array","items":{"type":"string"},"maxItems":20,"title":"Manifest","description":"Percorsi nel repository. Vuoto = go.mod, package.json, requirements.txt e pom.xml alla radice"},
    "iac_templates":{"type":"boolean","title":"Patch IaC da modelli","default":true,"description":"Correzioni dei finding iac-misconfig con i modelli revisionati inclusi"},
    "asset":{"type":"string","title":"Asset","description":"Glob sull'asset dei finding da considerare, es. https://github.com/example/shop. Vuoto = tutti"},
    "min_severity":{"type":"string","title":"Gravità minima","enum":["info","low","medium","high","critical"],"default":"medium"},
    "max_prs":{"type":"integer","title":"Massimo PR per esecuzione","default":5,"minimum":1,"maximum":20},
    "branch_prefix":{"type":"string","title":"Prefisso dei branch","default":"checkmate/fix-"},
    "labels":{"type":"array","items":{"type":"string"},"maxItems":10,"title":"Etichette"},
    "allow_insecure_http":{"type":"boolean","title":"Permetti http (solo laboratorio)","default":false},
    "ca_file":{"type":"string","title":"File CA (PEM)","description":"Percorso assoluto, interno al rootfs del plugin"},
    "server_name":{"type":"string","title":"Nome del server TLS"},
    "insecure_skip_verify":{"type":"boolean","title":"Non verificare il certificato (solo laboratorio)","default":false},
    "retries":{"type":"integer","title":"Ritentativi su 429/5xx","default":2,"maximum":5},
    "timeout_ms":{"type":"integer","title":"Timeout complessivo (ms)","default":120000,"maximum":300000}
  },
  "required":["provider","repo","token_env"]
}`),
		Inputs: []plugincontract.Port{
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "In dry_run: i finding package-vuln (osv-lookup) e iac-misconfig (iac-scan) da correggere"},
			{Name: "plan", Type: plugincontract.TypeAny, RequiresApproval: true, Description: "In apply: il piano del dry run, solo dall'uscita approved di approval-gate"},
		},
		Outputs: []plugincontract.Port{
			{Name: "plan", Type: plugincontract.TypeAny, Description: "In dry_run, se c'è almeno una PR da aprire: il piano (repository, branch, file, righe prima e dopo, digest). Collegalo all'ingresso di approval-gate"},
			{Name: "prs", Type: plugincontract.TypeAny, Description: "Una riga per PR: azione (planned, opened, exists, skipped, error), branch, file, numero e URL"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Conteggi per azione, repository, modalità e avvisi"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"action", "branch", "file", "title", "pr", "reason"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Piano dei bump dalle vulnerabilità dei lockfile",
				Description: "repo-scan legge i lockfile, osv-lookup trova le vulnerabilità e remediation-pr in dry_run calcola le PR di bump dei manifest senza scrivere nulla. Il piano va ad approval-gate, che lo manda su Slack con notify.",
				Config:      json.RawMessage(`{"provider":"github","repo":"example/shop","token_env":"REMEDIATION_PR_TOKEN","min_severity":"high","max_prs":3}`),
				Chain:       []string{"repo-scan", "osv-lookup", "remediation-pr", "approval-gate", "notify"},
			},
			{
				Title:       "Apertura delle PR approvate",
				Description: "Il secondo nodo, in apply, riceve sulla porta plan solo ciò che esce dall'uscita approved di approval-gate e apre le PR in bozza del piano, senza ricalcolarle. Il repository deve stare in REMEDIATION_PR_ALLOWED_REPOS.",
				Config:      json.RawMessage(`{"mode":"apply","provider":"github","repo":"example/shop","token_env":"REMEDIATION_PR_TOKEN","max_prs":3,"labels":["security","dependencies"]}`),
				Chain:       []string{"remediation-pr", "approval-gate", "remediation-pr"},
			},
			{
				Title:       "Patch IaC su GitLab",
				Description: "Le configurazioni errate di iac-scan con un modello revisionato (container privilegiati, blocco dell'accesso pubblico S3) diventano merge request in bozza sul branch main, dopo l'approvazione.",
				Config:      json.RawMessage(`{"provider":"gitlab","base_url":"https://gitlab.example.com/api/v4","repo":"platform/infra","base_branch":"main","token_env":"GITLAB_REMEDIATION_TOKEN","min_severity":"medium"}`),
				Chain:       []string{"iac-scan", "remediation-pr", "approval-gate", "remediation-pr"},
			},
		},
	}
}

func main() { serve.Serve(remediationPR{}) }
