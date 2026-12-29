package routes

import (
	"go-va-continous-scanner/controller"
)

func (r RouteServiceImpl) HostRoute(controller *controller.HostController) {
	router := r.Router
	baseRouter := router.Group("/api/hosts")
	baseRouter.GET("/:id", controller.GetHost)
	baseRouter.POST("/", controller.CreateHost)
	baseRouter.PUT("/:id", controller.UpdateHost)
	baseRouter.DELETE("/:id", controller.DeleteHost)
	baseRouter.GET("", controller.GetAllHost)
}

func (r RouteServiceImpl) ServiceRoute(controller *controller.ServiceController) {
	router := r.Router
	baseRouter := router.Group("/api/services")
	baseRouter.GET("/:id", controller.GetService)
	baseRouter.POST("/", controller.CreateService)
	baseRouter.PUT("/:id", controller.UpdateService)
	baseRouter.DELETE("/:id", controller.DeleteService)
	baseRouter.GET("", controller.GetAllService)
}

func (r RouteServiceImpl) PortEnableRoute(controller *controller.PortEnableController) {
	router := r.Router
	baseRouter := router.Group("/api/port-enables")
	baseRouter.GET("/:id", controller.GetPortEnable)
	baseRouter.POST("/", controller.CreatePortEnable)
	baseRouter.PUT("/:id", controller.UpdatePortEnable)
	baseRouter.DELETE("/:id", controller.DeletePortEnable)
	baseRouter.GET("", controller.GetAllPortEnable)
}

func (r RouteServiceImpl) AssetRoute(controller *controller.AssetController) {
	router := r.Router
	// Metadati degli host dei finding. Lettura per tutti i ruoli, scrittura
	// per operator e admin (Guard: viewer è in sola lettura).
	baseRouter := router.Group("/api/assets")
	baseRouter.GET("", controller.ListAssets)
	baseRouter.POST("", controller.CreateAsset)
	baseRouter.GET("/:id", controller.GetAsset)
	baseRouter.PUT("/:id", controller.UpdateAsset)
	baseRouter.DELETE("/:id", controller.DeleteAsset)
}
