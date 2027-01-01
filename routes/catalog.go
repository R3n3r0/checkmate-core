package routes

import (
	"go-va-continous-scanner/controller"
)

// CatalogRoute registra il Workflow Hub: l'elenco dei playbook e
// l'installazione di uno. ":id" è l'ID del playbook (stringa, es.
// "web-quick-check"); non ci sono altre route sotto /api/catalog, quindi non
// si confonde con nulla.
func (r RouteServiceImpl) CatalogRoute(controller *controller.CatalogController) {
	router := r.Router
	router.GET("/api/catalog", controller.ListCatalog)
	router.POST("/api/catalog/:id/install", controller.InstallFromCatalog)
}
