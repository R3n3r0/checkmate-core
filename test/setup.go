package test

import (
	"testing"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/config"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/startup"
	"gorm.io/gorm"
)

func SetupRouter() (*gin.Engine, *gorm.DB) {
	logger.InitLogger()
	db := config.DatabaseConnection()
	routes := gin.Default()
	startupService := startup.NewInitServiceImpl(db, routes, pluginhost.NewRegistry())
	startupService.InitDb()
	startupService.InitRoute()
	return routes, db
}

// apriDB apre il database dei test (DB_TYPE) e chiude il suo pool a fine
// test: con Postgres e MySQL ogni pool lasciato aperto tiene connessioni
// fino alla fine del pacchetto, e il server arriva a "too many clients".
func apriDB(t testing.TB) *gorm.DB {
	t.Helper()
	db := config.DatabaseConnection()
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}
