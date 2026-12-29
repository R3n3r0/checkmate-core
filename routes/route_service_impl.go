package routes

import (
	"go-va-continous-scanner/web"

	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
)

type RouteServiceImpl struct {
	Router *gin.Engine
}

func NewRouteServiceImpl(Router *gin.Engine) RouteService {
	return &RouteServiceImpl{
		Router: Router,
	}
}

func (r RouteServiceImpl) SwaggerRoute() {
	router := r.Router
	router.GET("/docs/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))

	// La radice serve la console (build Vite incorporata, vedi web/embed.go),
	// con fallback su index.html per le route del client.
	consoleRoutes(router, web.FS)
}
