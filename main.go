package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	// I dati dei fusi nel binario: le finestre delle regole di policy
	// (services/policy/finestre.go) caricano i fusi IANA anche in un
	// container senza /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/config"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/backup"
	"go-va-continous-scanner/services/startup"
)

// loggerSenzaQueryOIDC è il logger HTTP di gin, identico a quello di default
// (stesso formato, stessi colori sul terminale), ma che sulle route /auth/*
// logga il path senza la query string: in quella query passano code e state
// dell'OIDC, che non devono finire nei log. Sulle altre route la query resta,
// perché utile a capire le richieste.
func loggerSenzaQueryOIDC() gin.HandlerFunc {
	return gin.LoggerWithConfig(gin.LoggerConfig{
		Formatter: func(param gin.LogFormatterParams) string {
			var statusColor, methodColor, resetColor string
			if param.IsOutputColor() {
				statusColor = param.StatusCodeColor()
				methodColor = param.MethodColor()
				resetColor = param.ResetColor()
			}
			if param.Latency > time.Minute {
				param.Latency = param.Latency.Truncate(time.Second)
			}
			// param.Path include la query; sulle route OIDC usiamo il solo path.
			path := param.Path
			if param.Request != nil && strings.HasPrefix(param.Request.URL.Path, "/auth/") {
				path = param.Request.URL.Path
			}
			return fmt.Sprintf("[GIN] %v |%s %3d %s| %13v | %15s |%s %-7s %s %#v\n",
				param.TimeStamp.Format("2006/01/02 - 15:04:05"),
				statusColor, param.StatusCode, resetColor,
				param.Latency,
				param.ClientIP,
				methodColor, param.Method, resetColor,
				path,
			)
		},
	})
}

// @title go-va-continuous-scanner API
// @version 0.1.0
// @description Sistema di cybersecurity a plugin (scan/healthcheck/exploit) orchestrabili in un flow.
// @BasePath /api
func main() {
	logger.InitLogger()

	// Sottocomandi di manutenzione (backup, restore): usano la stessa
	// configurazione del database del server ed escono senza avviarlo.
	if len(os.Args) > 1 && backup.Comandi[os.Args[1]] {
		// Lo standard output può essere il backup stesso (--out -): i log
		// vanno sullo standard error.
		logger.GetLogger().SetOutput(os.Stderr)
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		code := backup.CLI(ctx, os.Args[1], os.Args[2:], config.DatabaseConnection, os.Stdin, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}

	// Registry dei plugin: creato qui così che il suo ciclo di vita (in
	// particolare la terminazione dei subprocess) sia legato a quello dell'app.
	registry := pluginhost.NewRegistry()
	defer registry.Close()

	// Fuori dallo sviluppo gin non deve girare in debug mode: stampa le route e
	// avvisi a ogni avvio. GIN_MODE=debug lo riattiva.
	if os.Getenv(gin.EnvGinMode) == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	db := config.DatabaseConnection()
	// gin.New() invece di gin.Default() per sostituire il logger di default:
	// quello logga il path con la query string, e sulle route /auth/* lì
	// compaiono code e state dell'OIDC (segreti di un solo uso). Teniamo
	// Recovery() e un logger identico a quello di default, ma che sulle route
	// OIDC logga solo il path senza query.
	router := gin.New()
	router.Use(loggerSenzaQueryOIDC(), gin.Recovery())
	// Nessun proxy fidato: X-Forwarded-For non deve poter falsificare
	// l'indirizzo del client. Dietro un reverse proxy va impostato qui.
	_ = router.SetTrustedProxies(nil)

	initService := startup.NewInitServiceImpl(db, router, registry)
	initService.InitDb()    // migrate + seed
	initService.InitRoute() // controller, route e caricamento plugin

	// Di default solo loopback: per esporre l'API serve BIND_ADDR, e allora
	// sono obbligatori API_TOKEN e ALLOWED_HOSTS (vedi middleware.FromEnv).
	addr := net.JoinHostPort(middleware.BindHost(), helper.GetEnvOrDefault("PORT", "8080").(string))
	srv := &http.Server{Addr: addr, Handler: router, ReadHeaderTimeout: 10 * time.Second}

	// Avvio non bloccante per poter gestire lo shutdown graceful.
	go func() {
		logger.LogInfo("server in ascolto su " + addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.LogErrorAndBlock(err, "errore avvio server")
		}
	}()

	// Attendi SIGINT/SIGTERM per uno spegnimento pulito.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	logger.LogInfo("shutdown in corso...")

	initService.Shutdown() // ferma lo scheduler cron

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.LogErrorWithLine(err, "shutdown server non pulito")
	}
}
