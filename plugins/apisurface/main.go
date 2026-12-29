// api-surface trova e legge la superficie API di un sito: le specifiche
// OpenAPI 3 e Swagger 2 pubblicate (percorsi noti o una spec_url), gli
// endpoint GraphQL con l'introspection e gli IDE web, le pagine Swagger UI e
// ReDoc.
//
// Dalla specifica ricava le operazioni con i requisiti di sicurezza e
// segnala quelle che si possono chiamare senza credenziali, i server
// dichiarati in http e quelli di staging o interni. I server fuori dallo
// stesso host del bersaglio si riportano ma non si contattano mai, e i $ref
// non si risolvono (niente richieste verso host scelti da chi scrive la
// specifica). Con probe (spento di default) il plugin chiama in GET o HEAD
// le sole operazioni senza parametri, sullo stesso host, per confermare se
// rispondono senza credenziali.
//
// Le relazioni (porta relations, findingkit) collegano il sito alle API,
// le API alle operazioni e ai server, e le entita' ai loro finding: la
// console le disegna come grafo.
//
// Tutte le richieste passano da netguard; i redirect si seguono solo sullo
// stesso host.
package main

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

// opzioni e' la config validata.
type opzioni struct {
	SpecURL       *url.URL
	SpecPaths     []string
	GraphQL       bool
	GraphQLPaths  []string
	Introspection bool
	DocsUI        bool
	Probe         bool
	MaxProbes     int
	MaxOperazioni int
	Timeout       time.Duration
	Insicuro      bool
}

func (apisurface) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezza, daFinding, err := risolviURL(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	base, err := NormalizzaURL(grezza)
	if err != nil {
		return plugincontract.Output{}, err
	}
	o, err := valida(cfg, base)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if len(daFinding) > 0 {
		// Le specifiche che http-exposure ha gia' visto si provano per prime.
		if l, err := percorsi("spec_paths", append(daFinding, o.SpecPaths...)); err == nil {
			o.SpecPaths = l
		}
	}
	specEP, gqlEP := leggiEndpoint(in.Data["endpoints"], base)
	if len(specEP) > 0 {
		if l, err := percorsi("spec_paths", append(o.SpecPaths, specEP...)); err == nil {
			o.SpecPaths = l
		}
	}
	if len(gqlEP) > 0 {
		if l, err := percorsi("graphql_paths", append(o.GraphQLPaths, gqlEP...)); err == nil {
			o.GraphQLPaths = l
		}
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(err))
	}
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	a := &analisi{o: o, base: base, client: nuovoClient(base, o)}
	a.esegui(cctx)
	if ctx.Err() != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %s", pulisci(ctx.Err()))
	}
	if cctx.Err() != nil {
		a.incompleta("tempo esaurito prima di finire i controlli")
	}
	return a.output(), nil
}

var Plugin plugincontract.Plugin = apisurface{}

func main() { serve.Serve(Plugin) }
