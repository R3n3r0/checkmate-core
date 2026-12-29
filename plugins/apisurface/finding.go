package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

func (a *analisi) aggiungiFinding(f plugincontract.Finding, entTipo, entID string) {
	if !f.Normalize() {
		return
	}
	if !a.chiavi[f.Key] {
		a.chiavi[f.Key] = true
		a.findings = append(a.findings, f)
	}
	a.relazione(findingkit.VersoFinding(entTipo, entID, f))
}

func (a *analisi) relazione(r findingkit.Relazione) {
	if r.Valida() != nil || a.viste[r.Chiave()] {
		return
	}
	if len(a.relazioni) >= maxRelazioni {
		a.troncate++
		return
	}
	a.viste[r.Chiave()] = true
	a.relazioni = append(a.relazioni, r)
}

func (a *analisi) costruisci() {
	asset := Origine(a.base)
	porta := portaDi(a.base)
	base := func(key string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding {
		return plugincontract.Finding{
			Asset: asset, Kind: kindAPI, Key: key, Severity: sev, Title: titolo, Detail: dettaglio,
			Port: porta, Protocol: "tcp", Evidence: ev,
		}
	}

	nOp := 0
	for _, t := range a.spec {
		idAPI := Pulita(t.URL)
		a.relazione(findingkit.NuovaRelazione("asset", asset, findingkit.RelEspone, "api", idAPI))
		ev := map[string]any{
			"spec_url": idAPI, "format": t.Spec.Formato, "version": t.Spec.Versione, "title": t.Spec.Titolo,
			"operations": len(t.Spec.Operazioni), "security_schemes": nomiSchemi(t.Spec.Schemi),
		}
		sevSpec := plugincontract.SeverityLow
		dettaglio := "La specifica dell'API è pubblica: rivela tutte le operazioni, i parametri e gli schemi di autenticazione, e accorcia la ricognizione di un attaccante. Se l'API non è pubblica, servire la specifica solo dietro autenticazione o solo in rete interna."
		if len(t.Spec.Schemi) == 0 && len(t.Spec.Operazioni) > 0 {
			dettaglio += " La specifica non dichiara alcuno schema di sicurezza."
		}
		a.aggiungiFinding(base("spec"+t.URL.EscapedPath(), sevSpec,
			fmt.Sprintf("Specifica %s %s esposta (%d operazioni)", nomeFormato(t.Spec.Formato), t.Spec.Versione, len(t.Spec.Operazioni)),
			dettaglio, ev), "api", idAPI)

		for _, s := range t.Server {
			if s.Host == "" {
				continue
			}
			idSrv := s.Schema + "://" + s.Host
			if s.Host != a.base.Hostname() || s.Schema != a.base.Scheme {
				a.relazione(findingkit.NuovaRelazione("api", idAPI, findingkit.RelInstrada, "asset", idSrv))
			}
			evS := map[string]any{"server": s.URL, "spec_url": idAPI, "in_scope": s.InScope}
			// Il bersaglio stesso (un server relativo, o lo stesso host e
			// schema) non e' una rivelazione: http in chiaro sul sito e' di
			// http-headers.
			if s.InScope && s.Schema == a.base.Scheme {
				continue
			}
			if s.Schema == "http" && !locale(s.Host) {
				a.aggiungiFinding(base("server-http/"+s.Host, plugincontract.SeverityMedium,
					"La specifica dichiara un server in http: "+s.Host,
					"Le chiamate verso un server http viaggiano in chiaro, credenziali e token compresi. Servire l'API solo in https e correggere la specifica.",
					evS), "api", idAPI)
			}
			if interno(s.Host) && !s.InScope {
				a.aggiungiFinding(base("server-internal/"+s.Host, plugincontract.SeverityLow,
					"La specifica pubblica rivela un server interno: "+s.Host,
					"La specifica pubblica cita un indirizzo privato o un nome interno: rivela la rete interna. Togliere dalla specifica pubblica i server non raggiungibili da Internet.",
					evS), "api", idAPI)
			} else if staging.MatchString(s.Host) && !s.InScope {
				a.aggiungiFinding(base("server-staging/"+s.Host, plugincontract.SeverityLow,
					"La specifica pubblica rivela un server di staging o test: "+s.Host,
					"Gli ambienti di sviluppo e test sono di solito meno protetti della produzione e hanno spesso dati veri. Toglierli dalla specifica pubblica e verificare che non siano raggiungibili da Internet. Il plugin non li contatta.",
					evS), "api", idAPI)
			}
		}

		for j, op := range t.Spec.Operazioni {
			idOp := op.Metodo + " " + asset + t.BasePath + op.Path
			a.relazione(findingkit.NuovaRelazione("api", idAPI, findingkit.RelEspone, "operation", idOp))
			pr, sondata := t.Probe[j]
			var sev plugincontract.Severity
			var titolo, dett string
			switch {
			case sondata && pr.Esito == "open":
				sev = plugincontract.SeverityMedium
				titolo = fmt.Sprintf("%s %s risponde senza credenziali", op.Metodo, op.Path)
				dett = fmt.Sprintf("Il probe ha chiamato l'operazione senza credenziali e ha ricevuto %d.", pr.Status)
				if op.Anonima {
					dett += " La specifica la dichiara senza autenticazione."
				} else {
					dett += " La specifica dichiara un'autenticazione che il server non applica."
				}
				dett += " Verificare che i dati restituiti siano davvero pubblici; altrimenti richiedere l'autenticazione."
			case sondata && pr.Esito == "protected":
				// Il server chiede credenziali: la specifica sbaglia, l'API no.
				continue
			case op.Anonima:
				sev = plugincontract.SeverityLow
				if scrittura(op.Metodo) {
					sev = plugincontract.SeverityMedium
				}
				titolo = fmt.Sprintf("%s %s dichiarata senza autenticazione", op.Metodo, op.Path)
				dett = "La specifica non richiede credenziali per questa operazione (nessun requisito di sicurezza, o un requisito vuoto). Se non è un'operazione pubblica, aggiungere il requisito di sicurezza e applicarlo sul server."
				if scrittura(op.Metodo) {
					dett += " È un'operazione di scrittura: un accesso anonimo può modificare dati."
				}
			default:
				continue
			}
			if nOp >= maxFindingOperazioni {
				a.troncate++
				continue
			}
			nOp++
			evO := map[string]any{
				"method": op.Metodo, "path": op.Path, "operation_id": op.OperationID, "spec_url": idAPI,
				"declared_anonymous": op.Anonima, "security": op.Sicurezza, "deprecated": op.Deprecata,
			}
			if sondata {
				evO["probe_status"], evO["probe_outcome"] = pr.Status, pr.Esito
			}
			a.aggiungiFinding(base("op-unauth/"+op.Metodo+op.Path, sev, titolo, dett, evO), "operation", idOp)
		}
	}

	for _, g := range a.graphql {
		idG := asset + g.Path
		a.relazione(findingkit.NuovaRelazione("asset", asset, findingkit.RelEspone, "api", idG))
		for _, tipo := range []string{"query", "mutation", "subscription"} {
			for _, campo := range g.Campi[tipo] {
				a.relazione(findingkit.NuovaRelazione("api", idG, findingkit.RelEspone, "operation", strings.ToUpper(tipo)+" "+idG+"#"+campo))
			}
		}
		if g.Introspection {
			a.aggiungiFinding(base("graphql/introspection", plugincontract.SeverityMedium,
				fmt.Sprintf("Introspection GraphQL aperta su %s (%d tipi)", g.Path, g.Tipi),
				"L'introspection consegna a chiunque lo schema completo: tipi, query, mutation e argomenti, comprese le operazioni non usate dal client. In produzione va disattivata o limitata agli utenti autenticati.",
				map[string]any{"path": g.Path, "types": g.Tipi, "queries": len(g.Campi["query"]), "mutations": len(g.Campi["mutation"]), "subscriptions": len(g.Campi["subscription"])}), "api", idG)
		}
		if g.IDE != "" {
			a.aggiungiFinding(base("graphql/ide", plugincontract.SeverityLow,
				fmt.Sprintf("IDE GraphQL esposto su %s (%s)", g.Path, g.IDE),
				"Un IDE web (GraphiQL, Playground, Altair) pubblico facilita l'esplorazione e l'abuso dell'API. Disattivarlo in produzione o metterlo dietro autenticazione.",
				map[string]any{"path": g.Path, "product": g.IDE}), "api", idG)
		}
	}

	for _, d := range a.docs {
		a.aggiungiFinding(base("docs-ui"+strings.TrimRight(d.Path, "/"), plugincontract.SeverityInfo,
			fmt.Sprintf("Documentazione interattiva dell'API su %s (%s)", d.Path, d.Prodotto),
			"Una pagina Swagger UI, ReDoc o simile è pubblica: permette di esplorare e provare l'API dal browser. Se l'API non è pubblica, toglierla o proteggerla.",
			map[string]any{"path": d.Path, "product": d.Prodotto}), "asset", asset)
	}
	if a.troncate > 0 {
		a.avvisa("%d finding di operazioni o relazioni oltre i tetti (%d finding di operazioni, %d relazioni) non riportati", a.troncate, maxFindingOperazioni, maxRelazioni)
	}
}
