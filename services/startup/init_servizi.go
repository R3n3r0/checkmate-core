package startup

import (
	"fmt"

	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/routes"
	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/policystore"
)

// configuraFlow crea il motore dei workflow, collega il layer di conoscenza,
// chiude i run interrotti dal riavvio e riallinea gli ambiti, poi registra le
// route dei workflow.
func (m *InitServiceImpl) configuraFlow(esecutore pluginhost.EsecutoreCompleto, routerService routes.RouteService, guard middleware.Config, es *esecutori) (*flow.Service, *controller.WorkflowController) {
	// Flow engine: gestione ed esecuzione dei workflow (n8n-like).
	flowService := flow.NewService(m.Db, esecutore)
	// Layer di conoscenza (services/conoscenza, docs/DESIGN-AUDIT-PRODOTTO.md
	// §9): l'ingest unificato materializza il grafo delle relazioni (come oggi,
	// per exposure-graph) e, se è configurato un endpoint di embeddings
	// (CHECKMATE_EMBEDDINGS_*), indicizza relazioni e finding nella dimensione
	// vettoriale, partizionati per team + ingaggio. L'adapter si sceglie da
	// config: a vettoriale spento (endpoint vuoto) l'indice è un no-op e il
	// comportamento è identico a oggi (FAIL-OPEN sul semantico). Un errore qui è
	// solo di configurazione (adapter sconosciuto): non blocca l'avvio, si resta
	// al solo grafo.
	cfgConoscenza := conoscenza.ConfigDaEnv(helper.GetEnv)
	if ingeritore, err := conoscenza.NuovoIngeritoreDaConfig(m.Db, helper.GetEnv(conoscenza.EnvAdapterVettoriale), cfgConoscenza); err != nil {
		logger.LogErrorWithLine(err, "conoscenza: adapter vettoriale non configurato, si resta al solo grafo")
	} else {
		flowService.UsaConoscenza(ingeritore)
		// Il planner ReWOO legge la conoscenza come MEMORIA del bersaglio per
		// decomporre l'ingaggio (§9.4): usa lo STESSO indice vettoriale che
		// l'ingest alimenta, mai un client nuovo. L'IndiceVettoriale soddisfa
		// agent.Memoria (Cerca+Attivo); la ricerca è partizionata per
		// team+ingaggioID del run dal planner stesso. A vettoriale spento
		// Attivo()==false e il planner resta in fail-open (§9.5), come oggi.
		es.planner.Ricordi = ingeritore.Indice()
		if cfgConoscenza.Attivo() {
			logger.LogInfo("conoscenza: dimensione vettoriale attiva (endpoint di embeddings configurato)")
		}
	}
	// Prima del cron e delle route: un run rimasto RUNNING da prima del
	// riavvio non è in corso, è stato interrotto. Va chiuso come fallito,
	// così si vede e si può riprendere.
	if n, err := flowService.ChiudiRunInterrotti(); err != nil {
		logger.LogErrorWithLine(err, "chiusura dei run interrotti dal riavvio")
	} else if n > 0 {
		logger.LogInfo(fmt.Sprintf("run interrotti dal riavvio segnati come falliti: %d", n))
	}
	// Gli ambiti dei run calcolati con una regola vecchia (prima dei
	// parametri Target e della normalizzazione dei bersagli) si ricalcolano:
	// i finding aperti restano gli stessi invece di sdoppiarsi.
	if n, err := flowService.RiallineaTuttiGliAmbiti(); err != nil {
		logger.LogErrorWithLine(err, "riallineamento degli ambiti dei run")
	} else if n > 0 {
		logger.LogInfo(fmt.Sprintf("ambito ricalcolato per %d run", n))
	}
	WorkflowController := controller.NewWorkflowController(flowService, guard)
	routerService.WorkflowRoute(WorkflowController)
	return flowService, WorkflowController
}

// configuraPolicy carica le regole di policy del DB (più quelle delle variabili
// d'ambiente), avvia il controllo periodico e le collega al flow, all'agente e
// al planner.
func (m *InitServiceImpl) configuraPolicy(flowService *flow.Service, routerService routes.RouteService, guard middleware.Config, es *esecutori) {
	// Regole di policy del DB, insieme a quelle delle variabili d'ambiente:
	// in memoria, ricaricate dopo ogni scrittura e, per le scritture di
	// altre istanze, al controllo periodico. Le usano l'hook prima dei nodi
	// e le chiamate dell'agente. Se all'avvio non si caricano l'errore è
	// nel log e valgono le sole variabili finché il DB non risponde, con il
	// controllo dei bersagli in sola registrazione (DESIGN-POLICY.md §9).
	policyStore := policystore.NewStore(m.Db)
	if err := policyStore.Carica(); err == nil {
		logger.LogInfo("policy: regole del DB caricate")
	} else if policystore.FailClosed(helper.GetEnv) {
		// POLICY_FAIL_CLOSED acceso (opt-in): un primo caricamento fallito è
		// fatale, invece di proseguire nella finestra fail-open con le sole
		// regole delle variabili d'ambiente (DESIGN-POLICY.md §9,
		// docs/MESSA-IN-PRODUZIONE.md §4). Di default spento: comportamento
		// storico.
		logger.LogErrorAndBlock(err, "POLICY_FAIL_CLOSED attivo: le regole di policy del DB non si sono caricate all'avvio")
	}
	m.fermaPolicy = policyStore.Avvia(policystore.Intervallo)
	flowService.UsaPolicy(policyStore)
	es.agente.Policy = policyStore
	// Il planner usa le stesse regole per l'anteprima della decisione di ogni
	// task (con l'origine dedicata policy.OriginePlanner).
	es.planner.Policy = policyStore
	routerService.PolicyRoute(controller.NewPolicyController(policyStore, flowService, guard))
}
