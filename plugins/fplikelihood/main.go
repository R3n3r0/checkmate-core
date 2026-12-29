// fp-likelihood stima quanto e' probabile che una vulnerabilita' trovata a
// monte sia un falso positivo dovuto ai backport delle distribuzioni, e
// PROPONE il triage: non sopprime nulla.
//
// Il caso tipico: cve-lookup vede "OpenSSH 9.2p1" e riporta le CVE della
// 9.2p1 upstream, ma Debian 12 ha corretto la vulnerabilita' nel pacchetto
// 1:9.2p1-2+deb12u3 senza cambiare la versione upstream. Il plugin chiede
// alla distribuzione dell'host se il suo pacchetto e' affetto e da quale
// versione e' corretto:
//
//   - Debian: il bundle JSON del security tracker, letto in streaming;
//   - Ubuntu: i record OSV di Canonical (UBUNTU-CVE-…) da osv.dev;
//   - Red Hat (e Rocky, AlmaLinux): i VEX CSAF per CVE.
//
// Distribuzione, pacchetto sorgente e versione installata vengono, in
// ordine, dalle evidenze del finding (package-vuln), dall'inventario dei
// pacchetti (porta packages), dalla config (assets) e dai banner (porta
// services). Dati e decisioni sono in cache nel processo e nello stato del
// nodo.
//
// Il plugin non puo' ne' deve cambiare il destino dei finding: un plugin non
// vede ne' imposta il triage, e togliere un finding dalla lista dei nodi a
// valle nasconderebbe un vero positivo alle notifiche. Quindi:
//
//   - nessuna uscita con i finding filtrati, nessuna regola per finding-filter;
//   - le proposte vanno sulla porta proposals (impronta, stato proposto
//     false_positive, motivo) e diventano finding info di kind fp-candidate,
//     con l'impronta del finding d'origine in evidence: la persona li guarda
//     e, se d'accordo, applica il triage dalla console;
//   - il finding d'origine resta dello scanner, con la sua gravita'.
//
// L'uscita findings c'e' solo se tutti gli ingressi attesi sono arrivati e
// ogni fonte interrogata ha risposto (o aveva una copia in cache): un
// controllo parziale risolverebbe i fp-candidate delle CVE non lette.
package main

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

const (
	kindCandidato = "fp-candidate"

	probMinDefault = 0.8
	cveDefault     = 500
	cveMassimo     = 5000
	ttlDefault     = 1440
	ttlMassimo     = 10080
	timeoutDefault = 300 * time.Second
	timeoutMassimo = 900 * time.Second
	maxRegoleAsset = 500
	maxProdotti    = 200
	maxRigheRender = 200
	maxMotivo      = 900
	maxChiaveOrig  = 400
	statoProposto  = "false_positive"
)

var kindDefault = []string{"cve", "package-vuln", "scanner-vuln"}

// kindDerivato dice se k è un kind dei plugin di analisi: riassumono altri finding e
// non sono vulnerabilita' di un pacchetto.
// Sono quelli di findingkit.Derivato, compreso il proprio fp-candidate.
func kindDerivato(k string) bool { return findingkit.Derivato(k) }

type fpLikelihood struct{}

func (fpLikelihood) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "fp-likelihood",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Stima se una CVE trovata a monte è un falso positivo da backport: chiede a Debian tracker, Ubuntu OSV e VEX di Red Hat se il pacchetto dell'host è affetto o già corretto. Propone il triage (finding fp-candidate e porta proposals) senza filtrare nulla: le notifiche restano.",
		// net:public: interroga a host fisso Debian tracker, OSV e VEX di Red Hat
		// (le variabili *_URL servono ai test).
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "sources":{"type":"array","title":"Fonti","items":{"type":"string","enum":["debian","ubuntu","redhat"]},"description":"Vuoto = tutte. Red Hat vale anche per Rocky e AlmaLinux"},
    "kinds":{"type":"array","title":"Kind da valutare","items":{"type":"string"},"description":"Default cve, package-vuln, scanner-vuln"},
    "assets":{"type":"string","format":"textarea","title":"Distribuzione degli host","description":"Lista JSON di {asset, distro}: asset o glob, distro come debian:12, ubuntu:22.04, rhel:9, rocky:9. Per gli host senza inventario. Al massimo 500"},
    "products":{"type":"object","title":"Prodotto → pacchetto sorgente","additionalProperties":{"type":"string"},"description":"Es. {\"php:php\": \"php8.2\"}: per i prodotti che la tabella interna non conosce. La chiave è vendor:product del CPE o il prodotto di nmap in minuscolo"},
    "min_likelihood":{"type":"number","title":"Probabilità minima per proporre","default":0.8,"minimum":0.5,"maximum":0.99},
    "use_banners":{"type":"boolean","title":"Usa i banner","default":true,"description":"Versione del pacchetto dal banner (OpenSSH di Debian e Ubuntu), con probabilità più bassa"},
    "require_packages":{"type":"boolean","title":"Richiedi l'inventario","default":false,"description":"Senza la porta packages il nodo non emette findings (i fp-candidate restano aperti)"},
    "expected_inputs":{"type":"integer","title":"Ingressi di finding attesi","default":1,"minimum":0,"maximum":3},
    "max_cves":{"type":"integer","title":"CVE per esecuzione","default":500,"minimum":1,"maximum":5000},
    "cache_ttl_minutes":{"type":"integer","title":"Validità della cache (minuti)","default":1440,"minimum":1,"maximum":10080},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":300000,"minimum":1000,"maximum":900000}
  }
}`),
		Inputs: append(findingkit.Ingressi("Finding con CVE da valutare (cve-lookup, osv-lookup, scanner-import)"),
			plugincontract.Port{Name: "packages", Type: "inventory", Description: "Inventario dei pacchetti (ssh-host-inventory, package-inventory): distribuzione e versioni installate"},
			plugincontract.Port{Name: "services", Type: plugincontract.TypeAny, Description: "Servizi di nmap-scan o banner-grab: i banner con la revisione del pacchetto"},
		),
		State: true,
		Outputs: []plugincontract.Port{
			{Name: "proposals", Type: plugincontract.TypeAny, Description: "Proposte di triage false_positive: impronta, asset, kind, key, motivo, probabilità. Da applicare a mano"},
			{Name: "assessments", Type: plugincontract.TypeAny, Description: "Una riga per finding valutato, con esito, probabilità e motivo"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding info fp-candidate, uno per proposta"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Conteggi, fonti e avvisi"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"verdict", "likelihood", "asset", "kind", "key", "distro", "package", "installed", "fixed_version", "source"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Backport di OpenSSH visti dal banner",
				Description: "cve-lookup riporta le CVE della versione upstream letta da nmap; fp-likelihood legge la revisione Debian o Ubuntu dal banner e chiede alla distribuzione se il pacchetto è già corretto. Con min_likelihood 0.7 anche le proposte da banner (probabilità 0,75) diventano fp-candidate da guardare.",
				Config:      json.RawMessage(`{"min_likelihood":0.7,"assets":[{"asset":"10.0.1.*","distro":"ubuntu:22.04"}]}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "fp-likelihood", "markdown-report"},
			},
			{
				Title:       "Inventario SSH per le CVE di nmap",
				Description: "Le CVE di cve-lookup sui servizi visti da nmap si confrontano con la versione installata davvero, letta da ssh-host-inventory sulla porta packages: le proposte hanno probabilità alta. require_packages evita che, se l'inventario non arriva, i fp-candidate si risolvano.",
				Config:      json.RawMessage(`{"require_packages":true,"sources":["debian","redhat"]}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "ssh-host-inventory", "fp-likelihood", "finding-events"},
			},
			{
				Title:       "Scanner importati e host RHEL",
				Description: "I plugin di Nessus importati con scanner-import hanno le CVE in evidence.cves: un finding è proposto solo se tutte le sue CVE risultano corrette o non affette per RHEL 9. Il prodotto PHP, che la tabella interna non conosce, si collega al pacchetto sorgente con products.",
				Config:      json.RawMessage(`{"assets":[{"asset":"*.prod.example.com","distro":"rhel:9"}],"products":{"php:php":"php"},"kinds":["scanner-vuln","cve"]}`),
				Chain:       []string{"scanner-import", "fp-likelihood", "jira-ticket"},
			},
		},
	}
}

var Plugin plugincontract.Plugin = fpLikelihood{}

func main() { serve.Serve(Plugin) }
