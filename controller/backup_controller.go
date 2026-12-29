package controller

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/backup"
)

// Backup scarica il backup del database, lo stesso di "checkmate backup":
// JSON Lines compresso con gzip, da ripristinare con "checkmate restore".
// È riservato all'amministratore (middleware.OpsAdmin) e finisce nell'audit
// log anche se è una GET.
//
// Lo stream parte subito, senza passare dalla memoria: un errore a metà non
// può più cambiare lo stato della risposta, già 200. Il file resta senza la
// riga di chiusura, e il ripristino lo rifiuta; l'errore va nel log.
// @Summary Backup del database
// @Tags system
// @Produce application/gzip
// @Param runs query bool false "includi lo storico dei run"
// @Param audit query bool false "includi l'audit log"
// @Success 200 {file} file "backup JSON Lines compresso"
// @Failure 409 {object} map[string]string
// @Router /admin/backup [get]
func (s *SystemController) Backup(c *gin.Context) {
	var op backup.Opzioni
	for nome, dest := range map[string]*bool{"runs": &op.Run, "audit": &op.Audit} {
		v := c.Query(nome)
		if v == "" {
			continue
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": nome + " deve essere true o false"})
			return
		}
		*dest = b
	}
	if !s.backupMu.TryLock() {
		c.JSON(http.StatusConflict, gin.H{"error": "c'è già un backup in corso"})
		return
	}
	defer s.backupMu.Unlock()

	nome := fmt.Sprintf("checkmate-backup-%s.jsonl.gz", s.ora().UTC().Format("20060102T150405Z"))
	h := c.Writer.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", `attachment; filename="`+nome+`"`)
	h.Set("Cache-Control", "no-store")
	c.Status(http.StatusOK)
	rie, err := backup.Esporta(c.Request.Context(), s.db, c.Writer, op)
	if err != nil {
		logger.LogErrorWithLine(err, "backup via API interrotto: il file scaricato è incompleto")
		return
	}
	logger.LogInfo(fmt.Sprintf("backup via API: %d righe in %d tabelle", rie.Totale(), len(rie.Tabelle)))
}
