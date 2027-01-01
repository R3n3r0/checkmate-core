package startup

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/routes"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/assets"
	"go-va-continous-scanner/services/audit"
	"go-va-continous-scanner/services/catalog"
	"go-va-continous-scanner/services/engagementstore"
	"go-va-continous-scanner/services/flow"
	"go-va-continous-scanner/services/nlbuilder"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/relazioni"
	"go-va-continous-scanner/services/settings"
)

// configuraIngaggi collega lo store degli ingaggi/perimetro al flow, al planner
// e al controller dei workflow (per l'aggancio run→ingaggio), e registra la
// console degli ingaggi.
func (m *InitServiceImpl) configuraIngaggi(flowService *flow.Service, routerService routes.RouteService, guard middleware.Config, es *esecutori, workflowController *controller.WorkflowController) {
	// Ingaggi/perimetro del DB (services/engagementstore): un run legato a un
	// ingaggio ne proietta perimetro, finestre e soglia di intrusività nello
	// stadio dell'ingaggio di policy.Decidi (docs/DESIGN-AUDIT-PRODOTTO.md
	// §1.4). Come per le regole, la cache si ricarica dopo ogni scrittura e al
	// controllo periodico. Se all'avvio non si carica l'errore è nel log; a
	// differenza delle regole è fail-closed per l'offensivo al momento della
	// decisione (un'azione offensiva legata a un ingaggio illeggibile non
	// parte), non all'avvio. Un run con IngaggioID 0 (il default) si decide
	// identico a prima: lo store non cambia il percorso storico.
	engagementStore := engagementstore.NewStore(m.Db)
	if err := engagementStore.Carica(); err == nil {
		logger.LogInfo("ingaggi: caricati dal DB")
	} else {
		logger.LogErrorWithLine(err, "ingaggi: non caricati all'avvio (fail-closed al momento della decisione per i run legati)")
	}
	m.fermaIngaggi = engagementStore.Avvia(engagementstore.Intervallo)
	flowService.UsaIngaggi(engagementStore)
	// Un run lanciato con ingaggio_id (POST /api/workflows/:id/run) vi si lega
	// qui: senza questo aggancio nessun run avrebbe mai un IngaggioID, e lo
	// stadio dell'ingaggio di policy.Decidi non scatterebbe mai (§1.6).
	workflowController.UsaIngaggi(engagementStore)
	// Il planner legge il nome dell'ingaggio del run dallo store (dato non
	// fidato, dato al modello solo fra delimitatori): fail-open, se non lo
	// trova pianifica dalla sola config e dal perimetro.
	es.planner.Ingaggi = descrizioneIngaggioStore{engagementStore}
	// Console degli ingaggi (docs/DESIGN-AUDIT-PRODOTTO.md §6): lista, creazione
	// in bozza, approvazione da parte di un'altra persona e risultati, con
	// l'accesso per team di perimetro.go.
	routerService.IngaggioRoute(controller.NewIngaggioController(engagementStore, m.Db, guard))
}

// configuraApprovazioni monta il servizio delle approvazioni (link firmati,
// promemoria della policy, prosecuzione dei run decisi prima di un riavvio) e
// lo collega al flow e al nodo approval-gate.
func (m *InitServiceImpl) configuraApprovazioni(cifratore *settings.Cifratore, baseURL string, notificatore *notifier.Notifier, flowService *flow.Service, routerService routes.RouteService, guard middleware.Config, es *esecutori) {
	// Approvazioni: i link firmati usano una chiave derivata da quella dei
	// segreti; CHECKMATE_PUBLIC_URL (già letto in baseURL sopra) compone i
	// link delle notifiche. Il controllo periodico chiude le richieste
	// scadute, manda i promemoria della policy e, subito all'avvio, fa
	// proseguire i run la cui decisione è arrivata prima di un riavvio.
	approvalService := approvals.NuovoServizio(approvals.NewStore(m.Db), func() ([]byte, error) {
		return cifratore.ChiaveDerivata(approvals.ScopoChiave)
	})
	approvalService.BaseURL = baseURL
	approvalService.Notifica = notificatore
	approvalService.Prosegui = func(ctx context.Context, runID uint) error {
		_, err := flowService.Prosegui(ctx, runID)
		return err
	}
	approvalService.InAttesa = flowService.InAttesa
	flowService.OnAttesa(approvalService.DopoAttesa)
	flowService.OnAnnullaAttesa(approvalService.Annulla)
	// Le regole con esito "approvazione" aprono le richieste nello stesso
	// servizio, prima che il nodo parta (DESIGN-POLICY.md §6, passo 7).
	flowService.UsaApprovazioni(approvalService)
	es.approvazioni.Servizio = approvalService
	m.fermaApprovazioni = approvalService.Avvia(time.Minute)
	routerService.ApprovalRoute(controller.NewApprovalController(approvalService, m.Db, guard))
}

// configuraScheduler avvia lo scheduler cron dei workflow e registra le route
// di trigger, playbook e del builder di workflow da linguaggio naturale.
func (m *InitServiceImpl) configuraScheduler(flowService *flow.Service, routerService routes.RouteService, guard middleware.Config, es *esecutori, settingsStore *settings.Store) {
	// Scheduler: pianifica i workflow tramite trigger cron persistiti.
	m.scheduler = flow.NewScheduler(m.Db, flowService)
	// TRIGGER_ASSET_CONCURRENCY: quanti run sugli asset girano insieme.
	if v := helper.GetEnv("TRIGGER_ASSET_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 64 {
			logger.LogErrorAndBlock(fmt.Errorf("TRIGGER_ASSET_CONCURRENCY=%q: serve un intero fra 1 e 64", v), "configurazione dello scheduler non valida")
		}
		m.scheduler.AssetConcurrency = n
	}
	scheduled := m.scheduler.LoadEnabled()
	m.scheduler.Start()
	logger.LogInfo(fmt.Sprintf("trigger pianificati: %d", scheduled))
	TriggerController := controller.NewTriggerController(m.scheduler)
	routerService.TriggerRoute(TriggerController)
	routerService.PlaybookRoute(controller.NewPlaybookController(flowService, m.scheduler, guard))

	// Workflow Hub: i playbook gratuiti incorporati nel binario. Un manifest
	// malformato è un errore di build, non di runtime: blocca l'avvio. Il feed
	// commerciale aggiunge qui una Source remota nell'edizione a pagamento.
	if bundled, err := catalog.Bundled(); err != nil {
		logger.LogErrorAndBlock(err, "catalogo dei playbook non valido")
	} else {
		routerService.CatalogRoute(controller.NewCatalogController(catalog.NewService(bundled), flowService, guard))
	}

	// nl-workflow-builder: bozza di workflow da una descrizione, con il
	// modello delle impostazioni e il catalogo dei plugin installati (nodi
	// integrati compresi, dal decoratore). La valida il servizio dei
	// workflow, il cron lo scheduler; non salva nulla.
	draftBuilder := nlbuilder.New(es.agente, flowService, m.scheduler.ValidaCron, settingsStore.Risolvi)
	routerService.WorkflowDraftRoute(controller.NewWorkflowDraftController(draftBuilder))
}

// configuraFinding collega lo store dei finding ai nodi che lo leggono, imposta
// la politica SLA, avvia la scadenza del triage e la pulizia dell'output dei
// run, e registra le route di finding, report, asset e sistema.
func (m *InitServiceImpl) configuraFinding(flowService *flow.Service, routerService routes.RouteService, guard middleware.Config, es *esecutori, settingsStore *settings.Store, auditStore *audit.Store) {
	// Finding, report, dashboard, health, metriche, audit log e backup.
	findingStore := flowService.Findings()
	// Scadenze SLA: la politica salvata dalla console (o i default) per
	// due_at, overdue e il nodo sla-breaches.
	findingStore.SetSLA(settingsStore.PoliticaSLA)
	es.sla.Findings = findingStore
	// I rischi accettati scaduti tornano da valutare: le letture li
	// trattano già così, il controllo periodico ne scrive la storia.
	m.fermaScadenze = findingStore.AvviaScadenzeTriage(time.Hour)
	// Pulizia dell'output dei run vecchi (services/flow/pulizia.go).
	pulizia := flow.Pulizia{Giorni: flow.DefaultGiorniOutput, Ultimi: flow.DefaultUltimiRun}
	for _, v := range []struct {
		nome string
		dst  *int
		max  int
	}{{"RUN_OUTPUT_RETENTION_DAYS", &pulizia.Giorni, 3650}, {"RUN_OUTPUT_KEEP_LAST", &pulizia.Ultimi, 10000}} {
		if s := helper.GetEnv(v.nome); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > v.max {
				logger.LogErrorAndBlock(fmt.Errorf("%s=%q: serve un intero fra 0 e %d", v.nome, s, v.max), "configurazione della pulizia dei run non valida")
			}
			*v.dst = n
		}
	}
	if pulizia.Giorni == 0 {
		logger.LogInfo("RUN_OUTPUT_RETENTION_DAYS=0: l'output dei run non viene mai potato")
	}
	m.fermaPulizia = flowService.AvviaPulizia(pulizia, 6*time.Hour)
	es.eventi.Findings = findingStore
	es.report.Findings = findingStore
	es.evidenze.Findings = findingStore
	es.grafo.Findings = findingStore
	es.grafo.Relazioni = relazioni.NewStore(m.Db)
	routerService.FindingRoute(controller.NewFindingController(findingStore, m.Registry, guard))
	routerService.ReportRoute(controller.NewReportController(findingStore))
	routerService.AssetRoute(controller.NewAssetController(assets.NewStore(m.Db), guard))
	routerService.SystemRoute(controller.NewSystemController(m.Db, findingStore, auditStore, m.Registry), guard)
}
