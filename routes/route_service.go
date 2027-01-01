package routes

import (
	"go-va-continous-scanner/controller"
	"go-va-continous-scanner/middleware"
)

type RouteService interface {
	SwaggerRoute()
	HostRoute(controller *controller.HostController)
	ServiceRoute(controller *controller.ServiceController)
	PortEnableRoute(controller *controller.PortEnableController)
	PluginRoute(controller *controller.PluginController)
	WorkflowRoute(controller *controller.WorkflowController)
	TriggerRoute(controller *controller.TriggerController)
	PlaybookRoute(controller *controller.PlaybookController)
	CatalogRoute(controller *controller.CatalogController)
	FindingRoute(controller *controller.FindingController)
	ReportRoute(controller *controller.ReportController)
	SystemRoute(controller *controller.SystemController, guard middleware.Config)
	AuthRoute(controller *controller.AuthController)
	SettingsRoute(controller *controller.SettingsController)
	AccessRoute(controller *controller.AccessController)
	AssetRoute(controller *controller.AssetController)
	ApprovalRoute(controller *controller.ApprovalController)
	WorkflowDraftRoute(controller *controller.WorkflowDraftController)
	EvidenceRoute(controller *controller.EvidenceController)
	PolicyRoute(controller *controller.PolicyController)
	IngaggioRoute(controller *controller.IngaggioController)
}
