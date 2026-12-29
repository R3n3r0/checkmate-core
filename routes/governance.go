package routes

import (
	"go-va-continous-scanner/controller"
)

func (r RouteServiceImpl) ApprovalRoute(controller *controller.ApprovalController) {
	router := r.Router
	// Richieste di approvazione di approval-gate@builtin. Lettura per tutti
	// i ruoli; la decisione per chi ha il ruolo della richiesta (Guard tiene
	// il viewer fuori, il servizio controlla il resto).
	baseRouter := router.Group("/api/approvals")
	baseRouter.GET("", controller.ListApprovals)
	baseRouter.GET("/:id", controller.GetApproval)
	baseRouter.POST("/:id/decision", controller.DecideApproval)
	// Link firmati: senza login (middleware.PublicAPI), il token è nel body.
	router.POST("/api/approval-links/inspect", controller.InspectApprovalLink)
	router.POST("/api/approval-links/decide", controller.DecideApprovalLink)
}

func (r RouteServiceImpl) EvidenceRoute(controller *controller.EvidenceController) {
	router := r.Router
	// La chiave pubblica che verifica i pacchetti di evidenze di
	// evidence-pack@builtin: lettura per tutti i ruoli.
	router.GET("/api/evidence-pack/public-key", controller.PublicKey)
}

// AccessRoute registra i token API e le sessioni SSO, sotto /api/admin/:
// solo per l'amministratore (middleware.OpsAdmin).
func (r RouteServiceImpl) AccessRoute(controller *controller.AccessController) {
	baseRouter := r.Router.Group("/api/admin")
	baseRouter.GET("/api-keys", controller.ListKeys)
	baseRouter.POST("/api-keys", controller.CreateKey)
	baseRouter.DELETE("/api-keys/:id", controller.DeleteKey)
	baseRouter.GET("/sessions", controller.ListSessions)
	baseRouter.DELETE("/sessions/:id", controller.DeleteSession)
}

// PolicyRoute registra le regole di policy e le modalità del controllo dei
// bersagli, sotto /api/admin/ (solo l'amministratore, middleware.OpsAdmin,
// e tutto nell'audit log), e la
// previsione della policy su un workflow, con il perimetro della sua
// lettura.
func (r RouteServiceImpl) PolicyRoute(controller *controller.PolicyController) {
	baseRouter := r.Router.Group("/api/admin/policy")
	baseRouter.GET("/rules", controller.ListRules)
	baseRouter.POST("/rules", controller.CreateRule)
	baseRouter.PUT("/rules/:id", controller.UpdateRule)
	baseRouter.DELETE("/rules/:id", controller.DeleteRule)
	baseRouter.GET("/modes", controller.ListModes)
	baseRouter.PUT("/modes/:team", controller.SetMode)
	baseRouter.DELETE("/modes/:team", controller.DeleteMode)
	r.Router.GET("/api/workflows/:id/policy", controller.WorkflowPolicy)
}

// IngaggioRoute registra gli ingaggi/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md
// §6) sotto /api/engagements, nello stile di PolicyRoute. L'accesso è per team
// (controller/perimetro.go, caso /api/engagements/:id): la lista e i risultati
// si leggono con chi vede il team, la creazione e l'approvazione le fa chi lo
// gestisce (Guard tiene già il viewer in sola lettura, e lo store rifiuta
// l'auto-approvazione). Tutto passa dall'audit log, come il resto di /api.
func (r RouteServiceImpl) IngaggioRoute(controller *controller.IngaggioController) {
	baseRouter := r.Router.Group("/api/engagements")
	baseRouter.GET("", controller.ListEngagements)
	baseRouter.POST("", controller.CreateEngagement)
	baseRouter.GET("/:id", controller.GetEngagement)
	baseRouter.POST("/:id/approve", controller.ApproveEngagement)
	baseRouter.GET("/:id/results", controller.EngagementResults)
}
