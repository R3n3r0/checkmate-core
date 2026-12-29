package test

// Le ricette end-to-end della roadmap (docs/ROADMAP-PLUGINS.md, sezione 5)
// costruite come workflow e create con POST /api/workflows: la stessa
// validazione della console (plugin caricati, porte esistenti, tipi
// compatibili, ingressi obbligatori, approvazioni). I plugin sono i binari
// veri di plugins/, compilati dal test: il manifest è quello che il binario
// dichiara nell'handshake. Non si esegue nulla, quindi non servono rete né
// gli strumenti esterni (trivy, nmap, ZAP) che alcuni plugin richiedono.
//
// Oltre ai tipi il test controlla i cicli come li esegue l'engine
// (services/flow): un nodo con Items itera tutto ciò che sta a valle fino a
// collect, e durante i giri consegna solo la porta degli elementi. Quindi un
// edge da un'altra porta dell'iteratore non porta mai niente, e
// finding-events, approval-gate e i nodi con stato persistente non possono
// stare dentro un ciclo.

import (
	"encoding/json"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/pluginhost"
)

// pacchettoDi è la cartella in plugins/ di ogni plugin usato dalle ricette.
var pacchettoDi = map[string]string{
	"ad-ldap-audit": "adldapaudit", "alert": "alert", "api-surface": "apisurface",
	"auth-surface": "authsurface", "banner-grab": "bannergrab", "cloud-inventory": "cloudinventory",
	"cmdb-import": "cmdbimport", "collect": "collect", "compliance-map": "compliancemap",
	"container-scan": "containerscan", "csaf-advisory": "csafadvisory", "cspm-check": "cspmcheck",
	"ct-monitor": "ctmonitor", "cti-ioc-match": "ctiiocmatch", "cti-sighting-push": "ctisightingpush",
	"cve-lookup": "cvelookup", "dangling-dns": "danglingdns", "defectdojo-push": "defectdojo",
	"edge-shield": "edgeshield", "endpoint-coverage": "endpointcoverage", "epss-score": "epss",
	"exec-brief": "execbrief", "expect": "expect", "exploit-intel": "exploitintel",
	"finding-correlate": "correlate", "finding-filter": "findingfilter", "github-issue": "githubissue",
	"http": "httpcall", "http-headers": "httpheaders", "iac-scan": "iacscan", "image-trust": "imagetrust",
	"jira-ticket": "jiraticket", "js-secrets": "jssecrets", "k8s-audit": "k8saudit",
	"kev-check": "kevcheck", "lan-discovery": "landiscovery", "lookalike-domains": "lookalikedomains",
	"merge": "merge", "netblock-recon": "netblockrecon", "nmap-scan": "nmapscan", "notify": "notify",
	"nuclei-scan": "nucleiscan", "oidc-audit": "oidcaudit", "osv-lookup": "osvlookup",
	"port-scan": "portscan", "registry-audit": "registryaudit", "remediation-pr": "remediationpr",
	"remote-access-audit": "remoteaccess", "repo-scan": "reposcan", "risk-score": "riskscore",
	"sarif-export": "sarifexport", "scanner-import": "scannerimport", "servicenow-ticket": "servicenowticket",
	"smb-audit": "smbaudit", "split": "split", "ssh-audit": "sshaudit", "ssh-host-inventory": "sshhostinventory",
	"subdomain-enum": "subdomains", "subdomain-takeover": "subtakeover", "surface-scope": "surfacescope",
	"ticket-sync": "ticketsync", "tls-check": "tlscheck", "vuln-priority-intel": "vulnpriority",
	"web-crawl": "webcrawl", "web-fingerprint": "webfingerprint", "web-misconfig": "webmisconfig",
	"winrm-inventory": "winrminventory", "zap-baseline": "zapbaseline",
}

// iteratore descrive un plugin che può chiedere i giri (Output.Items): la
// porta su cui consegna gli elementi e l'opzione della config che li accende.
type iteratore struct {
	porta   string
	opzione string // "" = itera sempre
	def     bool
}

// iteratori sono i plugin inclusi che impostano Output.Items, con il loro
// default (verificato sul codice dei plugin).
var iteratori = map[string]iteratore{
	"surface-scope@subprocess":     {"host", "iterate", true},
	"subdomain-enum@subprocess":    {"subdomain", "iterate", true},
	"cmdb-import@subprocess":       {"host", "iterate", true},
	"cloud-inventory@subprocess":   {"asset", "iterate", true},
	"registry-audit@subprocess":    {"image", "iterate", true},
	"k8s-audit@subprocess":         {"image", "iterate", true},
	"web-crawl@subprocess":         {"page", "iterate", true},
	"netblock-recon@subprocess":    {"hosts", "iterate", false},
	"lookalike-domains@subprocess": {"lookalike", "iterate", false},
	"split@subprocess":             {"out", "", true},
	"csv@subprocess":               {"out", "", true},
}

// Nodi che non possono girare dentro un ciclo.
const (
	nodoEventi       = "finding-events@builtin"
	nodoApprovazione = "approval-gate@builtin"
)

type nodoRicetta struct {
	chiave, plugin, config string
}

type ricetta struct {
	nome  string
	nodi  []nodoRicetta
	archi [][2]string // "nodo.porta" → "nodo.porta"
}

// n aggiunge un nodo: plugin senza "@" è un subprocess.
func (r *ricetta) n(chiave, plugin, config string) *ricetta {
	if !strings.Contains(plugin, "@") {
		plugin += "@" + string(pluginhost.RuntimeSubprocess)
	}
	r.nodi = append(r.nodi, nodoRicetta{chiave, plugin, config})
	return r
}

// e aggiunge gli edge da una porta di uscita a una o più porte di ingresso.
func (r *ricetta) e(da string, a ...string) *ricetta {
	for _, x := range a {
		r.archi = append(r.archi, [2]string{da, x})
	}
	return r
}

func (r *ricetta) richiesta() dto.WorkflowCreateRequest {
	req := dto.WorkflowCreateRequest{Name: "ricetta " + r.nome}
	for i, n := range r.nodi {
		var cfg json.RawMessage
		if n.config != "" {
			cfg = json.RawMessage(n.config)
		}
		req.Nodes = append(req.Nodes, dto.NodeCreateDTO{Key: n.chiave, Name: n.chiave, PluginID: n.plugin, Config: cfg, PosX: 200 * i})
	}
	for _, a := range r.archi {
		fk, fp, _ := strings.Cut(a[0], ".")
		tk, tp, _ := strings.Cut(a[1], ".")
		req.Edges = append(req.Edges, dto.EdgeCreateDTO{FromKey: fk, FromPort: fp, ToKey: tk, ToPort: tp})
	}
	return req
}

func nuova(nome string) *ricetta { return &ricetta{nome: nome} }
