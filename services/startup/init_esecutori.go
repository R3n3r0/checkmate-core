package startup

import (
	"fmt"
	"os"

	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/routes"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/agent"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/assetmetasync"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/audit"
	"go-va-continous-scanner/services/evidencepack"
	"go-va-continous-scanner/services/exposuregraph"
	"go-va-continous-scanner/services/file_manager"
	"go-va-continous-scanner/services/findingevents"
	"go-va-continous-scanner/services/findingsreport"
	"go-va-continous-scanner/services/git_service"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/plugins"
	"go-va-continous-scanner/services/settings"
	"go-va-continous-scanner/services/slabreach"
)

// esecutori raccoglie i nodi integrati della catena di decoratori sopra il
// registry: creati insieme da costruisciEsecutori, i loro campi (store dei
// finding, firma, servizio di approvazione, policy) si collegano nelle fasi
// successive. Sono puntatori, quindi le assegnazioni si propagano.
type esecutori struct {
	eventi       *findingevents.Executor
	sla          *slabreach.Executor
	report       *findingsreport.Executor
	evidenze     *evidencepack.Executor
	grafo        *exposuregraph.Executor
	approvazioni *approvals.Executor
	agente       *agent.Executor
	planner      *agent.Pianificatore
}

// configuraPlugin carica dal DB i plugin abilitati e, in sviluppo, seed-a gli
// esempi da plugins/bin. Il registry persistente ha il DB come fonte di verità.
func (m *InitServiceImpl) configuraPlugin() *plugins.Service {
	pluginDir := helper.GetEnvOrDefault("PLUGIN_DIR", "plugins/bin").(string)
	installDir := helper.GetEnvOrDefault("PLUGIN_INSTALL_DIR", "plugins/installed").(string)
	keysDir := helper.GetEnvOrDefault("PLUGIN_KEYS_DIR", "plugins/keys").(string)
	verifier, err := plugins.LoadTrustedKeys(keysDir)
	if err != nil {
		logger.LogErrorWithLine(err, "caricamento chiavi fidate")
		verifier, _ = plugins.LoadTrustedKeys("")
	}
	// Installazione da repository: clone del sorgente e storage del binario
	// compilato (locale o S3, secondo FILE_STORAGE_TYPE).
	cloneDir := helper.GetEnvOrDefault("PLUGIN_CLONE_DIR", os.TempDir()).(string)
	depsDir := helper.GetEnvOrDefault("PLUGIN_DEPS_DIR", "plugins/deps").(string)
	pluginService := plugins.NewService(m.Db, m.Registry, installDir).
		WithVerifier(verifier).
		WithDepsDir(depsDir).
		WithAllowUnsandboxed(helper.GetEnv("PLUGIN_ALLOW_UNSANDBOXED") == "1").
		// install-repo accetta solo https://; percorsi locali e file:// solo in sviluppo.
		WithAllowLocalRepos(helper.GetEnv("PLUGIN_ALLOW_LOCAL_REPOS") == "1").
		WithSource(git_service.NewGitServiceImpl(cloneDir), file_manager.NewFileService())
	fromDB := pluginService.LoadEnabled()
	seeded := pluginService.SeedFromDir(pluginDir)
	logger.LogInfo(fmt.Sprintf("plugin: %d ricaricati dal DB, %d seed da %q", fromDB, seeded, pluginDir))
	return pluginService
}

// costruisciEsecutori monta la catena di decoratori built-in sopra il registry,
// dal nodo più interno (finding-events) al planner ReWOO più esterno, e collega
// gli store degli asset e dell'audit al nodo asset-meta-sync.
func (m *InitServiceImpl) costruisciEsecutori(auditStore *audit.Store) *esecutori {
	// Il nodo agente (agent@builtin) gira nell'host sopra il registry: engine
	// ed elenco dei plugin passano dal decoratore; installazione e
	// disinstallazione (pluginService) restano sul registry, fuori dalla
	// portata dell'agente.
	//
	// Sotto l'agente c'è il nodo sla-breaches@builtin, che legge lo storico
	// dei finding: anche lui un decoratore, con lo store collegato più sotto,
	// quando il servizio dei workflow l'ha creato. Ancora sotto c'è
	// finding-events@builtin, che emette cosa il run ha cambiato nello
	// storico: l'engine lo esegue per ultimo (services/findingevents).
	// Sopra sla-breaches il nodo findings-report@builtin, che compone il
	// report dallo stesso store, e sopra ancora asset-meta-sync@builtin,
	// che scrive i metadati degli host (con l'audit log) dalle righe a
	// monte.
	eventsExec := findingevents.New(m.Registry)
	slaExec := slabreach.New(eventsExec)
	reportExec := findingsreport.New(slaExec)
	// Accanto al report il nodo evidence-pack@builtin, che compone dallo
	// stesso store il pacchetto firmato per l'audit: store, archivio dei
	// run e chiave di firma si collegano più sotto.
	evidenceExec := evidencepack.New(reportExec)
	// Accanto il nodo exposure-graph@builtin, che compone il grafo dei
	// percorsi d'attacco dallo stesso store e dalle relazioni materializzate
	// dei run (services/relazioni).
	graphExec := exposuregraph.New(evidenceExec)
	// Sopra il report il nodo approval-gate@builtin, che mette il run in
	// attesa di una decisione (services/approvals): il servizio che decide
	// e fa proseguire i run si collega più sotto, dopo i workflow.
	approvalExec := approvals.New(graphExec)
	metaExec := assetmetasync.New(approvalExec)
	metaExec.Assets = assets.NewStore(m.Db)
	metaExec.Audit = auditStore.Record
	agentExec := agent.New(metaExec)
	// Sopra il worker ReAct il planner ReWOO (planner@builtin,
	// docs/DESIGN-AUDIT-PRODOTTO.md §5.1): un secondo nodo built-in che decora
	// il registry, intercetta il proprio ID e delega il resto. Decompone
	// l'ingaggio del run in un piano di task (una sola Generate, non react);
	// senza un run legato a un ingaggio non si attiva (comportamento storico).
	// È l'esecutore più esterno: da qui in poi si usa plannerExec.
	plannerExec := agent.NuovoPianificatore(agentExec)
	// I nodi che leggono i dati di tutti i team (accesso.NodiDiTutti) sono
	// i plugin che dichiarano reads:all-data, nodi integrati compresi: si
	// ricavano dall'elenco completo, sopra tutti i decoratori, e si
	// ricalcolano a ogni installazione o rimozione di un plugin.
	aggiornaNodiDiTutti := func() {
		accesso.ImpostaNodiDiTutti(pluginhost.ConEffetto(plannerExec.List(), plugincontract.EffectReadsAllData))
	}
	m.Registry.AlCambio(aggiornaNodiDiTutti)
	aggiornaNodiDiTutti()
	return &esecutori{
		eventi:       eventsExec,
		sla:          slaExec,
		report:       reportExec,
		evidenze:     evidenceExec,
		grafo:        graphExec,
		approvazioni: approvalExec,
		agente:       agentExec,
		planner:      plannerExec,
	}
}

// configuraEsecutoreELLM collega la sorgente LLM e quella dei segreti agli
// esecutori, prepara il notificatore e la firma delle evidenze, avvolge il
// planner nel semaforo globale delle esecuzioni e registra le route di
// impostazioni, evidenze e plugin.
func (m *InitServiceImpl) configuraEsecutoreELLM(cifratore *settings.Cifratore, es *esecutori, routerService routes.RouteService, guard middleware.Config, pluginService *plugins.Service) (*settings.Store, string, *notifier.Notifier, pluginhost.EsecutoreCompleto) {
	agentExec, plannerExec, evidenceExec := es.agente, es.planner, es.evidenze
	// Endpoint, chiave e modello dell'agente: impostazioni della console
	// (chiave cifrata con il cifratore dei segreti), poi l'ambiente.
	settingsStore := settings.NuovoStore(m.Db, cifratore)
	agentExec.LLM = settingsStore.Risolvi
	// Planner e worker riusano la STESSA sorgente LLM, mai un client nuovo (§5.6).
	plannerExec.LLM = settingsStore.Risolvi
	// Notifica lato server delle richieste di approvazione della policy
	// (services/notifier): CHECKMATE_PUBLIC_URL compone i link, la config la
	// rilegge a ogni invio dalle impostazioni (spenta per default). Il
	// trasporto è SSRF-safe (consegna/netguard). Si collega al servizio delle
	// approvazioni più sotto.
	baseURL, err := approvals.BaseURLDaEnv(helper.GetEnv(approvals.EnvPublicURL))
	logger.LogErrorAndBlock(err, "CHECKMATE_PUBLIC_URL non valido")
	notificatore := notifier.Nuovo(settingsStore.ConfigNotifica, baseURL)
	routerService.SettingsRoute(controller.NewSettingsController(settingsStore, guard, notificatore))
	// La chiave ed25519 dei pacchetti di evidenze deriva dalla chiave dei
	// segreti con uno scopo dedicato, separata da quella dei link di
	// approvazione e dalle chiavi che firmano i plugin.
	firmaEvidenze := evidencepack.NuovoFirmatario(func() ([]byte, error) {
		return cifratore.ChiaveDerivata(evidencepack.ScopoChiave)
	})
	evidenceExec.Firma = firmaEvidenze
	evidenceExec.Archivio = evidencepack.NuovoArchivio(m.Db)
	routerService.EvidenceRoute(controller.NewEvidenceController(firmaEvidenze))
	// Semaforo GLOBALE sulle esecuzioni di plugin/nodi: non più di
	// MAX_ESECUZIONI_CONCORRENTI insieme, fra tutti i run del flow, l'agente e
	// POST /api/plugins/execute. 0 = nessun limite (lo usano i test). Avvolge
	// il planner (l'esecutore più esterno, sopra il worker) prima di passarlo
	// sia al controller dei plugin sia al servizio dei workflow, così il tetto
	// è condiviso.
	var esecutore pluginhost.EsecutoreCompleto = plannerExec
	maxConcorrenza := leggiInteroEnv("MAX_ESECUZIONI_CONCORRENTI", pluginhost.DefaultMaxConcorrenza, 0, 1024)
	if lim := pluginhost.NuovoLimiteConcorrenza(plannerExec, maxConcorrenza); lim != nil {
		esecutore = lim
		logger.LogInfo(fmt.Sprintf("esecuzioni di plugin/nodi contemporanee limitate a %d (MAX_ESECUZIONI_CONCORRENTI)", maxConcorrenza))
	} else {
		logger.LogInfo("MAX_ESECUZIONI_CONCORRENTI=0: esecuzioni di plugin/nodi contemporanee illimitate")
	}
	PluginController := controller.NewPluginController(esecutore, pluginService)
	routerService.PluginRoute(PluginController)
	return settingsStore, baseURL, notificatore, esecutore
}
