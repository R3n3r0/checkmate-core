// internet-search-discovery cerca nei motori di ricerca di Internet (Shodan,
// Censys) gli host che rispondono a una query dell'utente: un'organizzazione,
// un certificato, un favicon, un titolo di pagina. E' discovery passiva: il
// plugin parla solo con l'API del motore, mai con gli host trovati.
//
// Le condizioni con cui e' uscito dal tier "Da valutare" (ROADMAP-PLUGINS.md,
// 4.4) sono regole del plugin, non consigli:
//
//   - BYOK: nessuno dei due motori ha un piano gratuito utilizzabile per la
//     ricerca. La chiave e' del cliente, letta da una variabile d'ambiente
//     (api_key_env), mai dalla config.
//   - Budget di crediti per run: max_credits limita le richieste che possono
//     consumare crediti. Su Shodan il conteggio (host/count) e il saldo
//     (api-info) sono gratuiti e servono a pianificare le pagine prima di
//     spendere; una pagina costa un credito se la query ha un filtro o se non
//     e' la prima. Su Censys ogni pagina vale un credito nel budget.
//   - Uscita solo verso surface-scope: quello che una query attribuisce a
//     un'organizzazione puo' essere di chiunque (un IP riassegnato, un
//     certificato condiviso, un omonimo). L'unica uscita con i bersagli,
//     candidates, ha il tipo unscoped, che l'host collega solo all'ingresso
//     search di surface-scope: nessuno scanner attivo li riceve senza lo
//     scope. Il plugin non emette finding e non itera.
//
// Se una richiesta fallisce l'uscita candidates manca: un elenco a meta'
// farebbe risolvere a surface-scope gli shadow-asset che non contiene. Se
// invece la ricerca si ferma al budget o a max_results, candidates esce come
// {"values": [...], "partial": true}: surface-scope fa passare gli host nello
// scope ma non emette gli shadow-asset.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

type ricerca struct{}

func (ricerca) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "internet-search-discovery",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Discovery passiva su Shodan o Censys con la chiave del cliente: gli IP e i nomi che rispondono a una query, con un budget di crediti per run. I risultati possono essere di terzi: escono solo verso surface-scope, che applica lo scope. Nessun contatto con gli host, nessun finding.",
		// net:public: API di Shodan o Censys a host fisso; secrets: api_key_env e
		// org_id_env.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectSecrets},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "provider":{"type":"string","enum":["shodan","censys"],"title":"Motore","description":"Shodan (chiave API) o Censys Platform (personal access token)"},
    "queries":{"type":"array","items":{"type":"string","maxLength":512},"minItems":1,"maxItems":10,"title":"Query","description":"Nella sintassi del motore, es. org:\"Example S.p.A.\" o ssl.cert.subject.cn:example.com su Shodan, host.dns.names: example.com su Censys"},
    "api_key_env":{"type":"string","title":"Chiave API da variabile d'ambiente","description":"Nome della variabile con la chiave Shodan o il token Censys, es. SHODAN_API_KEY. Obbligatoria, da elencare in PLUGIN_ENV_ALLOW"},
    "org_id_env":{"type":"string","title":"Organizzazione Censys da variabile d'ambiente","description":"Solo Censys: nome della variabile con l'ID dell'organizzazione i cui crediti si usano"},
    "max_credits":{"type":"integer","title":"Budget di crediti per run","default":1,"minimum":1,"maximum":100,"description":"Richieste che possono consumare crediti, al massimo. Oltre, la ricerca si ferma e lo dice"},
    "max_results":{"type":"integer","title":"Massimo bersagli","default":1000,"minimum":1,"maximum":10000,"description":"IP e nomi distinti raccolti, al massimo"},
    "include_hostnames":{"type":"boolean","title":"Anche i nomi","default":true,"description":"Oltre agli IP, i nomi che il motore associa agli host"},
    "estimate_only":{"type":"boolean","title":"Solo stima","default":false,"description":"Solo Shodan: conta i risultati e i crediti che servirebbero senza spenderne"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  },
  "required":["provider","queries","api_key_env"]
}`),
		Outputs: []plugincontract.Port{
			{Name: portaCandidati, Type: plugincontract.TypeUnscoped, Description: "IP e nomi trovati, non filtrati: si collegano solo all'ingresso search di surface-scope. Assente se una ricerca è fallita o con estimate_only"},
			{Name: enrich.PortaSommario, Type: plugincontract.TypeAny, Description: "Motore, query, crediti spesi e residui, conteggi, avvisi. Nessun bersaglio"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"query", "ip", "port", "transport", "hostnames", "org", "product", "last_seen"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Host dell'organizzazione su Shodan, nello scope",
				Description: "Cerca su Shodan gli host attribuiti all'organizzazione e quelli con un certificato del dominio, con al massimo 3 crediti per run. I risultati passano da surface-scope (ingresso search), che tiene solo domini e reti dell'azienda: solo quelli arrivano a port-scan.",
				Config:      json.RawMessage(`{"provider":"shodan","queries":["org:\"Example S.p.A.\"","ssl.cert.subject.cn:example.com"],"api_key_env":"SHODAN_API_KEY","max_credits":3}`),
				Chain:       []string{"internet-search-discovery", "surface-scope", "port-scan", "tls-check"},
			},
			{
				Title:       "Quanto costerebbe, senza spendere crediti",
				Description: "Con estimate_only il plugin usa solo le chiamate gratuite di Shodan (saldo e conteggio): il sommario dice quanti risultati ha ogni query e quanti crediti servirebbero per leggerli tutti. Nessun bersaglio esce.",
				Config:      json.RawMessage(`{"provider":"shodan","queries":["http.favicon.hash:-1234567890","org:\"Example S.p.A.\" port:3389"],"api_key_env":"SHODAN_API_KEY","estimate_only":true}`),
				Chain:       []string{"internet-search-discovery", "notify"},
			},
			{
				Title:       "Censys accanto ai certificati, verso lo stesso scope",
				Description: "Censys Platform con il token e l'organizzazione del cliente trova gli host con nomi del dominio; subdomain-enum porta i nomi dei certificati su sources. surface-scope unisce le due fonti e con l'inventario segnala gli shadow asset.",
				Config:      json.RawMessage(`{"provider":"censys","queries":["host.dns.names: example.com"],"api_key_env":"CENSYS_TOKEN","org_id_env":"CENSYS_ORG_ID","max_credits":5,"max_results":2000}`),
				Chain:       []string{"internet-search-discovery", "subdomain-enum", "surface-scope", "finding-events", "notify"},
			},
		},
	}
}

func (ricerca) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	var base string
	if o.provider == provShodan {
		base, err = enrich.BaseURL(EnvURLShodan, urlShodan)
	} else {
		base, err = enrich.BaseURL(EnvURLCensys, urlCensys)
	}
	if err != nil {
		return plugincontract.Output{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	hc := enrich.Client()
	r := nuovaRaccolta(o.risultati, o.nomi)

	var e *esito
	if o.provider == provShodan {
		e, err = eseguiShodan(ctx, hc, base, o, r)
	} else {
		e, err = eseguiCensys(ctx, hc, base, o, r)
	}
	if err != nil {
		return plugincontract.Output{}, err
	}
	if ctx.Err() != nil {
		e.completo = false
		e.avvisa("tempo esaurito: la ricerca non è finita")
	}
	if r.scartati > 0 {
		e.avvisa(fmt.Sprintf("%d IP o nomi nelle risposte non validi o non pubblici, ignorati", r.scartati))
	}

	sommario := map[string]any{
		"provider": o.provider, "queries": e.perQuery, "credits_budget": o.crediti,
		"credits_spent": e.spesi, "credits_needed": e.stimaTotal, "estimate_only": o.stima,
		"ips": len(r.ips), "names": len(r.domini), "truncated": e.troncato,
		"complete": e.completo, "candidates_emitted": e.completo && !o.stima,
	}
	if o.provider == provShodan {
		sommario["plan"] = e.piano
		if e.residui != stimaSenzaSaldo {
			sommario["credits_left"] = e.residui - e.spesi
		}
	}
	if o.provider == provCensys {
		// Censys non ha un conteggio gratuito: credits_needed non si stima.
		delete(sommario, "credits_needed")
	}
	if len(e.avvisi) > 0 {
		sommario["warnings"] = e.avvisi
	}
	dati := map[string]any{enrich.PortaSommario: sommario}
	// Un elenco a meta' farebbe risolvere a surface-scope gli shadow-asset
	// che non contiene: con una richiesta fallita la porta manca. Il budget
	// raggiunto invece e' la scelta dell'utente, e l'elenco esce.
	// Con il budget o max_results raggiunti l'elenco esce, ma marcato
	// parziale: surface-scope fa passare gli host e non emette gli
	// shadow-asset, che risolverebbe come spariti.
	if e.completo && !o.stima {
		if e.troncato {
			dati[portaCandidati] = map[string]any{"values": r.lista(), "partial": true}
		} else {
			dati[portaCandidati] = r.lista()
		}
	}
	return plugincontract.Output{Data: dati, Render: enrich.Render(r.righe)}, nil
}

func main() { serve.Serve(ricerca{}) }
