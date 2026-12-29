package controller

import (
	"bytes"
	"context"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/audit"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/metrics"
	"gorm.io/gorm"
)

// SystemController espone health check, metriche Prometheus, audit log e
// backup del database.
type SystemController struct {
	db       *gorm.DB
	findings *findings.Store
	audit    *audit.Store
	registry *pluginhost.Registry

	// dalDB tiene per durataCache i valori delle metriche letti dal
	// database: uno scrape ogni 15 secondi non deve diventare due query di
	// GROUP BY ogni 15 secondi per ogni Prometheus in alta affidabilità.
	cacheMu sync.Mutex
	dalDB   *valoriDB

	// backupMu permette un solo backup alla volta: ognuno legge tutto il
	// database.
	backupMu sync.Mutex
	// ora è time.Now; i test possono sostituirla.
	ora func() time.Time
}

// durataCache è quanto restano validi i valori delle metriche letti dal
// database.
const durataCache = 30 * time.Second

// valoriDB sono le metriche calcolate dal database, con l'istante della
// lettura.
type valoriDB struct {
	letti time.Time
	runs  map[string]int64
	open  map[string]int64
}

func NewSystemController(db *gorm.DB, findingStore *findings.Store, auditStore *audit.Store, registry *pluginhost.Registry) *SystemController {
	return &SystemController{db: db, findings: findingStore, audit: auditStore, registry: registry, ora: time.Now}
}

// Health risponde 200 se il server è su e il database risponde, 503
// altrimenti. Sta fuori da /api e non chiede token, così lo usano i probe; il
// controllo dell'header Host di Guard vale comunque.
// @Summary Health check
// @Tags system
// @Produce json
// @Success 200 {object} map[string]string
// @Failure 503 {object} map[string]string
// @Router /health [get]
func (s *SystemController) Health(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	sqlDB, err := s.db.DB()
	if err == nil {
		err = sqlDB.PingContext(ctx)
	}
	if err != nil {
		logger.LogErrorWithLine(err, "health check: database non raggiungibile")
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "error", "db": "error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "db": "ok"})
}

// valori ritorna le metriche lette dal database, al più vecchie di
// durataCache.
func (s *SystemController) valori() (*valoriDB, error) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if v := s.dalDB; v != nil && s.ora().Sub(v.letti) < durataCache {
		return v, nil
	}
	runs, err := s.findings.RunsByStatus()
	if err != nil {
		return nil, err
	}
	open, err := s.findings.OpenBySeverity()
	if err != nil {
		return nil, err
	}
	s.dalDB = &valoriDB{letti: s.ora(), runs: runs, open: open}
	return s.dalDB, nil
}

// Metrics espone le metriche nel formato testuale di Prometheus: quelle di
// processo (services/metrics: run conclusi e loro durata, esecuzioni dei
// nodi, guasti del sandbox, richieste HTTP), che ripartono da zero a ogni
// avvio, e quelle lette dal database, in cache per 30 secondi.
//
// checkmate_workflow_runs_total è contato sui run salvati: cancellando un
// workflow il suo storico sparisce e il contatore scende, che per Prometheus
// è un reset.
// @Summary Metriche Prometheus
// @Tags system
// @Produce plain
// @Success 200 {string} string "metriche"
// @Router /metrics [get]
func (s *SystemController) Metrics(c *gin.Context) {
	v, err := s.valori()
	if err != nil {
		internalError(c, err, "metriche: lettura dal database fallita")
		return
	}

	var b bytes.Buffer
	runs := make([]metrics.Campione, 0, len(v.runs))
	for st, n := range v.runs {
		runs = append(runs, metrics.Campione{Valori: []string{st}, Valore: float64(n)})
	}
	// Ordinati, così l'output non cambia ordine da uno scrape all'altro.
	sort.Slice(runs, func(i, j int) bool { return runs[i].Valori[0] < runs[j].Valori[0] })
	_ = metrics.ScriviContatore(&b, "checkmate_workflow_runs_total",
		"Esecuzioni di workflow salvate nel database, per stato.", []string{"status"}, runs)

	open := make([]metrics.Campione, 0, len(findings.Severities))
	for _, sev := range findings.Severities {
		open = append(open, metrics.Campione{Valori: []string{string(sev)}, Valore: float64(v.open[string(sev)])})
	}
	_ = metrics.ScriviGauge(&b, "checkmate_findings_open",
		"Finding aperti attivi, senza rischi accettati e falsi positivi, per gravità (aggiornato al più ogni 30 secondi).", []string{"severity"}, open)
	_ = metrics.ScriviGauge(&b, "checkmate_plugins_loaded", "Plugin caricati nel registry.", nil,
		[]metrics.Campione{{Valore: float64(len(s.registry.List()))}})

	// Gli errori di scrittura in un bytes.Buffer non capitano: gli unici
	// possibili sono di programmazione (label sbagliate), e fanno panic.
	if err := metrics.Predefinito.Scrivi(&b); err != nil {
		internalError(c, err, "metriche: scrittura fallita")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/plain; version=0.0.4; charset=utf-8", b.Bytes())
}

// ListAudit restituisce l'audit log, dal più recente.
// @Summary Audit log
// @Tags system
// @Produce json
// @Param page query int false "pagina, da 1"
// @Param size query int false "elementi per pagina (default 50, massimo 500)"
// @Success 200 {object} dto.AuditPage
// @Router /audit [get]
func (s *SystemController) ListAudit(c *gin.Context) {
	page, size := 1, audit.DefaultPageSize
	var err error
	if v := c.Query("page"); v != "" {
		if page, err = strconv.Atoi(v); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "page deve essere un intero"})
			return
		}
	}
	if v := c.Query("size"); v != "" {
		if size, err = strconv.Atoi(v); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "size deve essere un intero"})
			return
		}
	}
	resp, err := s.audit.List(page, size)
	if err != nil {
		internalError(c, err, "lettura audit log fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}
