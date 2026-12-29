package routes

import (
	"net/http"

	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/docs"
	"go-va-continous-scanner/middleware"

	"github.com/gin-gonic/gin"
)

func (r RouteServiceImpl) ReportRoute(controller *controller.ReportController) {
	router := r.Router
	baseRouter := router.Group("/api/reports")
	baseRouter.GET("/findings.pdf", controller.ReportPDF)
	baseRouter.GET("/findings.html", controller.ReportHTML)
}

func (r RouteServiceImpl) SystemRoute(controller *controller.SystemController, guard middleware.Config) {
	router := r.Router
	// Fuori da /api: niente token, per i probe. Il controllo di Host resta.
	router.GET("/health", controller.Health)
	// /metrics è dove Prometheus cerca di default: sta fuori da /api, quindi
	// la credenziale la controlla MetricsAuth (anche METRICS_TOKEN).
	// /api/metrics resta per i client che la usavano già.
	router.GET("/metrics", middleware.MetricsAuth(guard), controller.Metrics)
	router.GET("/api/metrics", controller.Metrics)
	router.GET("/api/audit", controller.ListAudit)
	router.GET("/api/admin/backup", controller.Backup)
	// La specifica OpenAPI dell'API, incorporata nel binario (docs/openapi.yaml).
	router.GET("/api/openapi.yaml", func(c *gin.Context) {
		c.Header("Cache-Control", "no-cache")
		c.Data(http.StatusOK, "application/yaml; charset=utf-8", docs.OpenAPI)
	})
}

func (r RouteServiceImpl) AuthRoute(controller *controller.AuthController) {
	router := r.Router
	// Fuori da /api: si raggiungono senza credenziali (servono a ottenerle).
	// Guard controlla comunque l'Host; il logout controlla da sé l'origine.
	router.GET("/auth/config", controller.Config)
	router.GET("/auth/login", controller.Login)
	router.GET("/auth/callback", controller.Callback)
	router.POST("/auth/logout", controller.Logout)
	router.GET("/api/me", controller.Me)
}

func (r RouteServiceImpl) SettingsRoute(controller *controller.SettingsController) {
	router := r.Router
	// Lettura per tutti i ruoli; PUT e test riservati all'amministratore
	// (middleware.SettingsAdmin).
	baseRouter := router.Group("/api/settings")
	baseRouter.GET("/llm", controller.GetLLM)
	baseRouter.PUT("/llm", controller.PutLLM)
	baseRouter.POST("/llm/test", controller.TestLLM)
	baseRouter.GET("/sla", controller.GetSLA)
	baseRouter.PUT("/sla", controller.PutSLA)
	baseRouter.DELETE("/sla", controller.DeleteSLA)
	baseRouter.GET("/approvals-notify", controller.GetApprovalsNotify)
	baseRouter.PUT("/approvals-notify", controller.PutApprovalsNotify)
	baseRouter.DELETE("/approvals-notify", controller.DeleteApprovalsNotify)
	baseRouter.POST("/approvals-notify/test", controller.TestApprovalsNotify)
}
