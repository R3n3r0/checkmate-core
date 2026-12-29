package startup

import (
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/startup/migrations"
)

func (m InitServiceImpl) InitDb() {
	m.migrate()
	m.seed()
}

// migrate porta lo schema e i dati allo stato corrente tramite il framework di
// migrazioni versionate (services/startup/migrations): un registro
// schema_migrations tiene traccia di cosa è già stato applicato, e Esegui
// applica in ordine le migrazioni pendenti. Un tempo era una sequenza inline
// di AutoMigrate con dentro i backfill; ora quel contenuto è la migrazione
// 0001_baseline. L'errore blocca l'avvio come prima (LogErrorAndBlock).
func (m InitServiceImpl) migrate() {
	logger.LogErrorAndBlock(migrations.Esegui(m.Db), "migrazioni del database fallite")
}

// defaultServices è il catalogo di riconoscimento servizi distribuito con
// l'applicazione: la regex viene confrontata con il banner letto sulla porta per
// capire che servizio la occupa. È dato di riferimento, non dato dell'utente.
var defaultServices = []model.Service{
	{Name: "SSH", Regex: `(?i)^SSH-\d`},
	{Name: "HTTP", Regex: `(?i)^HTTP/\d`},
	{Name: "FTP", Regex: `(?i)^220[- ].*(ftp|filezilla|vsftpd|proftpd)`},
	{Name: "SMTP", Regex: `(?i)^220[- ].*(smtp|postfix|exim|sendmail)`},
	{Name: "MySQL", Regex: `(?i)(mysql|mariadb)`},
	{Name: "PostgreSQL", Regex: `(?i)postgres`},
	{Name: "Redis", Regex: `(?i)^-ERR|^\+PONG|redis`},
	{Name: "RDP", Regex: `(?i)^\x03\x00`},
}

// seed inserisce i dati di riferimento mancanti. È idempotente: gira a ogni
// avvio e aggiunge solo i servizi non ancora presenti, così un catalogo
// modificato dall'utente non viene sovrascritto.
func (m InitServiceImpl) seed() {
	added := 0
	for _, svc := range defaultServices {
		var count int64
		if err := m.Db.Model(&model.Service{}).Where("name = ?", svc.Name).Count(&count).Error; err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("seed: verifica servizio %q", svc.Name))
			continue
		}
		if count > 0 {
			continue
		}
		if err := m.Db.Create(&model.Service{Name: svc.Name, Regex: svc.Regex}).Error; err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("seed: inserimento servizio %q", svc.Name))
			continue
		}
		added++
	}
	if added > 0 {
		logger.LogInfo(fmt.Sprintf("seed: %d servizi di default inseriti", added))
	}
}
