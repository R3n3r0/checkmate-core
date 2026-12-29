package routes

import (
	"go-va-continous-scanner/controller"
)

func (r RouteServiceImpl) FindingRoute(controller *controller.FindingController) {
	router := r.Router
	baseRouter := router.Group("/api/findings")
	baseRouter.GET("", controller.ListFindings)
	// Le route statiche convivono con /:id: gin preferisce il segmento
	// statico, quindi "events" ed "export.csv" non finiscono nel parametro.
	baseRouter.GET("/events", controller.ListEvents)
	baseRouter.GET("/export.csv", controller.ExportCSV)
	baseRouter.GET("/hosts", controller.ListHosts)
	baseRouter.GET("/trend", controller.Trend)
	baseRouter.GET("/:id", controller.GetFinding)
	// Triage: lettura per tutti i ruoli, scrittura per operator e admin
	// (Guard: viewer è in sola lettura). POST /triage è statico come
	// "events": non si confonde con /:id.
	baseRouter.POST("/triage", controller.BulkTriage)
	baseRouter.PATCH("/:id/triage", controller.TriageFinding)
	baseRouter.POST("/:id/comments", controller.AddComment)
	baseRouter.GET("/:id/history", controller.TriageHistory)
	router.GET("/api/dashboard/summary", controller.Summary)
}
