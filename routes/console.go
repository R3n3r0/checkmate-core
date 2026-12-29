package routes

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
)

// consoleRoutes serve la console (build Vite in web/dist) come single page
// application: i file esistenti vengono serviti così come sono, ogni altro
// percorso GET riceve index.html e la route la risolve il router del browser
// (/findings, /workflows/3...). Mai per /api/* e /docs/*: lì un percorso
// sconosciuto resta un 404 vero, altrimenti un client dell'API riceverebbe
// HTML al posto di un errore.
func consoleRoutes(router *gin.Engine, files fs.FS) {
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		// Build mancante: l'API funziona comunque, la console no.
		index = []byte("<!doctype html><title>checkmate</title><p>Console non compilata: esegui <code>make ui</code>.</p>")
	}

	serveIndex := func(c *gin.Context) {
		// index.html cambia a ogni build e punta agli asset con hash: non va
		// mai tenuto in cache, gli asset sì.
		c.Header("Cache-Control", "no-cache")
		c.Data(http.StatusOK, "text/html; charset=utf-8", index)
	}

	router.GET("/", serveIndex)
	router.GET("/assets/*filepath", func(c *gin.Context) {
		name := path.Join("assets", path.Clean("/"+c.Param("filepath")))
		if _, err := fs.Stat(files, name); err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		c.Header("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeFileFS(c.Writer, c.Request, files, name)
	})

	router.NoRoute(func(c *gin.Context) {
		p := c.Request.URL.Path
		if strings.HasPrefix(p, "/api/") || p == "/api" || strings.HasPrefix(p, "/docs") {
			if strings.HasPrefix(p, "/api") {
				c.JSON(http.StatusNotFound, gin.H{"error": "endpoint inesistente"})
			} else {
				c.Status(http.StatusNotFound)
			}
			return
		}
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.Status(http.StatusNotFound)
			return
		}
		// File alla radice della build (favicon.svg...).
		name := strings.TrimPrefix(path.Clean(p), "/")
		if name != "" && name != "index.html" {
			if st, err := fs.Stat(files, name); err == nil && !st.IsDir() {
				http.ServeFileFS(c.Writer, c.Request, files, name)
				return
			}
		}
		serveIndex(c)
	})
}
