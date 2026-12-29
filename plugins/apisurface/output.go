package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// operazioni e' l'uscita operations.
func (a *analisi) operazioni() []any {
	out := []any{}
	for _, t := range a.spec {
		for j, op := range t.Spec.Operazioni {
			m := map[string]any{
				"kind": "rest", "spec": Pulita(t.URL), "method": op.Metodo, "path": op.Path,
				"url": Origine(a.base) + t.BasePath + op.Path, "operation_id": op.OperationID,
				"anonymous": op.Anonima, "security": op.Sicurezza, "deprecated": op.Deprecata,
				"no_required_params": op.SenzaParametri,
			}
			if pr, ok := t.Probe[j]; ok {
				m["probe"] = pr
			}
			out = append(out, m)
		}
	}
	for _, g := range a.graphql {
		for _, tipo := range []string{"query", "mutation", "subscription"} {
			for _, campo := range g.Campi[tipo] {
				out = append(out, map[string]any{
					"kind": "graphql", "spec": Origine(a.base) + g.Path, "method": strings.ToUpper(tipo),
					"path": g.Path, "operation_id": campo, "url": Origine(a.base) + g.Path,
				})
			}
		}
	}
	return out
}

func (a *analisi) output() plugincontract.Output {
	res := map[string]any{"url": Pulita(a.base), "requests": a.richieste, "probes": a.probe}
	spec := []any{}
	for _, t := range a.spec {
		anon := 0
		for _, op := range t.Spec.Operazioni {
			if op.Anonima {
				anon++
			}
		}
		spec = append(spec, map[string]any{
			"url": Pulita(t.URL), "format": t.Spec.Formato, "version": t.Spec.Versione, "title": t.Spec.Titolo,
			"api_version": t.Spec.VersAPI, "operations": len(t.Spec.Operazioni), "anonymous_operations": anon,
			"security_schemes": t.Spec.Schemi, "servers": t.Server, "truncated": t.Spec.Troncata,
		})
	}
	gql := []any{}
	for _, g := range a.graphql {
		gql = append(gql, map[string]any{
			"path": g.Path, "endpoint": g.Endpoint, "introspection": g.Introspection, "ide": g.IDE, "types": g.Tipi,
			"queries": len(g.Campi["query"]), "mutations": len(g.Campi["mutation"]), "subscriptions": len(g.Campi["subscription"]),
		})
	}
	docs := []any{}
	for _, d := range a.docs {
		docs = append(docs, d)
	}
	res["specs"], res["graphql"], res["docs_ui"] = spec, gql, docs
	res["relations"] = len(a.relazioni)
	res["warnings"] = a.avvisi

	dati := map[string]any{"result": res, "operations": a.operazioni(), findingkit.PortaRelazioni: findingkit.RelazioniData(a.relazioni)}
	if len(spec) > 0 {
		dati["spec"] = spec[0]
	}
	switch {
	case !a.raggiunto:
		res["error"] = fmt.Sprintf("nessuna risposta da %s", netguard.Oscura(a.base.String()))
		if len(a.avvisi) > 0 {
			res["error"] = res["error"].(string) + ": " + a.avvisi[0]
		}
	case a.incompleto != "":
		// Un controllo senza risposta: una lista di finding parziale farebbe
		// risolvere all'host quelli che non si sono potuti verificare.
		res["incomplete"] = a.incompleto + ": findings non emessi, per non risolvere quelli aperti"
	default:
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(a.findings)
		res["findings"] = len(a.findings)
	}
	return plugincontract.Output{Data: dati, Render: findingkit.RenderGrafo(a.relazioni)}
}
