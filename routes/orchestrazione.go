package routes

import (
	"go-va-continous-scanner/controller"
)

func (r RouteServiceImpl) PluginRoute(controller *controller.PluginController) {
	router := r.Router
	baseRouter := router.Group("/api/plugins")
	baseRouter.GET("", controller.ListPlugins)
	baseRouter.POST("/execute", controller.ExecutePlugin)
	baseRouter.POST("/install", controller.InstallPlugin)
	baseRouter.POST("/install-repo", controller.InstallPluginFromRepo)
	// Dopo le route statiche: in GET l'unica altra è l'elenco, quindi
	// /:id/docs non si confonde con nulla (gli ID nome@runtime non hanno "/").
	baseRouter.GET("/:id/docs", controller.GetPluginDocs)
	// Capability Linux per plugin: lettura per tutti, concessione solo admin
	// (middleware.PluginAdmin).
	baseRouter.GET("/:id/capabilities", controller.GetPluginCapabilities)
	baseRouter.PUT("/:id/capabilities", controller.PutPluginCapabilities)
	baseRouter.DELETE("/:id", controller.UninstallPlugin)
}

func (r RouteServiceImpl) WorkflowRoute(controller *controller.WorkflowController) {
	router := r.Router
	baseRouter := router.Group("/api/workflows")
	baseRouter.POST("", controller.CreateWorkflow)
	baseRouter.GET("", controller.ListWorkflows)
	baseRouter.GET("/:id", controller.GetWorkflow)
	baseRouter.PUT("/:id", controller.UpdateWorkflow)
	baseRouter.PUT("/:id/enabled", controller.SetWorkflowEnabled)
	baseRouter.DELETE("/:id", controller.DeleteWorkflow)
	baseRouter.POST("/:id/run", controller.RunWorkflow)
	baseRouter.GET("/:id/runs", controller.ListRuns)
	baseRouter.GET("/:id/state", controller.ListNodeStates)
	baseRouter.DELETE("/:id/state/:nodeId", controller.ResetNodeState)
	// "compare" è statico: gin lo preferisce a /:runId.
	router.GET("/api/runs/compare", controller.CompareRuns)
	router.GET("/api/runs/:runId", controller.GetRun)
	router.GET("/api/runs/:runId/summary", controller.GetRunSummary)
	router.POST("/api/runs/:runId/resume", controller.ResumeRun)
}

func (r RouteServiceImpl) TriggerRoute(controller *controller.TriggerController) {
	router := r.Router
	router.POST("/api/workflows/:id/triggers", controller.CreateTrigger)
	router.GET("/api/workflows/:id/triggers", controller.ListTriggers)
	router.DELETE("/api/triggers/:triggerId", controller.DeleteTrigger)
}

func (r RouteServiceImpl) PlaybookRoute(controller *controller.PlaybookController) {
	router := r.Router
	// "import" è statico: gin lo preferisce a /:id.
	router.POST("/api/workflows/import", controller.ImportWorkflow)
	router.GET("/api/workflows/:id/export", controller.ExportWorkflow)
	router.GET("/api/workflows/:id/revisions", controller.ListRevisions)
	router.GET("/api/workflows/:id/revisions/:version", controller.GetRevision)
	router.POST("/api/workflows/:id/revisions/:version/restore", controller.RestoreRevision)
	router.POST("/api/workflows/:id/run-assets", controller.RunOnAssets)
	router.DELETE("/api/workflows/:id/run-assets", controller.StopRunOnAssets)
}

func (r RouteServiceImpl) WorkflowDraftRoute(controller *controller.WorkflowDraftController) {
	router := r.Router
	// nl-workflow-builder: la bozza non si salva, ma consuma token del
	// modello delle impostazioni. È un POST: Guard tiene fuori il viewer,
	// come per il salvataggio del workflow. Segmento statico: non si
	// confonde con /:id.
	router.POST("/api/workflows/draft", controller.DraftWorkflow)
}
