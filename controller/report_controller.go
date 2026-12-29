package controller

import (
	"bytes"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/report"
)

// ReportController compone il report dei finding in PDF e in HTML.
type ReportController struct {
	store *findings.Store
}

func NewReportController(store *findings.Store) *ReportController {
	return &ReportController{store: store}
}

// build legge filtri e titolo e raccoglie i dati; se qualcosa non va ha già
// risposto e ritorna nil.
func (rc *ReportController) build(c *gin.Context) (*report.Report, *findings.ReportData) {
	filter, ok := filterOrBadRequest(c, rc.store)
	if !ok {
		return nil, nil
	}
	data, err := rc.store.Report(filter)
	if err != nil {
		internalError(c, err, "lettura dei dati del report fallita")
		return nil, nil
	}
	return report.Build(data, c.Query("title")), data
}

func reportFilename(data *findings.ReportData, ext string) string {
	return fmt.Sprintf(`attachment; filename="findings-report-%s.%s"`, data.GeneratedAt.Format("2006-01-02"), ext)
}

// ReportPDF restituisce il report dei finding in PDF.
// @Summary Report dei finding in PDF
// @Tags reports
// @Produce application/pdf
// @Param status query string false "open (default), resolved o all"
// @Param severity query string false "gravità minima: info, low, medium, high, critical"
// @Param asset query string false "asset esatto"
// @Param kind query string false "famiglia del finding"
// @Param workflow_id query int false "ID workflow"
// @Param search query string false "testo cercato in titolo, asset e key"
// @Param tag query string false "tag esatto dell'host (GET /api/assets)"
// @Param owner query string false "proprietario esatto dell'host; - per gli host senza"
// @Param criticality query string false "criticità minima dell'host: low, medium, high, critical; - per gli host senza"
// @Param title query string false "titolo del report"
// @Success 200 {file} file "PDF"
// @Router /reports/findings.pdf [get]
func (rc *ReportController) ReportPDF(c *gin.Context) {
	r, data := rc.build(c)
	if r == nil {
		return
	}
	// Il PDF si compone tutto in memoria: un errore diventa un 500, non un
	// file a metà.
	var buf bytes.Buffer
	if err := report.WritePDF(&buf, r, data.GeneratedAt); err != nil {
		internalError(c, err, "composizione del report PDF fallita")
		return
	}
	c.Header("Content-Disposition", reportFilename(data, "pdf"))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/pdf", buf.Bytes())
}

// ReportHTML restituisce il report dei finding come pagina HTML autonoma.
// @Summary Report dei finding in HTML
// @Tags reports
// @Produce text/html
// @Param status query string false "open (default), resolved o all"
// @Param severity query string false "gravità minima: info, low, medium, high, critical"
// @Param asset query string false "asset esatto"
// @Param kind query string false "famiglia del finding"
// @Param workflow_id query int false "ID workflow"
// @Param search query string false "testo cercato in titolo, asset e key"
// @Param tag query string false "tag esatto dell'host (GET /api/assets)"
// @Param owner query string false "proprietario esatto dell'host; - per gli host senza"
// @Param criticality query string false "criticità minima dell'host: low, medium, high, critical; - per gli host senza"
// @Param title query string false "titolo del report"
// @Success 200 {string} string "HTML"
// @Router /reports/findings.html [get]
func (rc *ReportController) ReportHTML(c *gin.Context) {
	r, data := rc.build(c)
	if r == nil {
		return
	}
	var buf bytes.Buffer
	if err := report.WriteHTML(&buf, r); err != nil {
		internalError(c, err, "composizione del report HTML fallita")
		return
	}
	// La CSP del report sostituisce quella della console: la pagina non ha
	// script né risorse esterne, solo il proprio foglio di stile.
	c.Header("Content-Security-Policy", report.HTMLContentSecurityPolicy)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Disposition", reportFilename(data, "html"))
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
}
