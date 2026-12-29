package config

import (
	"fmt"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// sqlitePath sceglie il file del database SQLite. Prima DB_NAME veniva letto e
// poi ignorato: il file era sempre "test.db" nella directory corrente, un nome
// che in produzione è quantomeno fuorviante.
func sqlitePath(dbName string) string {
	if dbName == "" {
		return "checkmate.db"
	}
	if filepath.Ext(dbName) == "" {
		return dbName + ".db"
	}
	return dbName
}

// sqliteDSN apre il file di sqlitePath con un'attesa sui lock e il journal
// WAL: run in parallelo (nodi, trigger sugli asset, run a mano) scrivono
// insieme, e senza attesa la seconda scrittura fallisce subito con
// "database is locked". Il backup è logico (services/backup), il WAL non
// lo tocca.
func sqliteDSN(dbName string) string {
	return sqlitePath(dbName) + "?_busy_timeout=10000&_journal_mode=WAL"
}

// DataDir è la directory dei dati locali del server, dove sta per esempio
// secret.key (services/settings): con SQLite quella del file del database,
// con MySQL e Postgres la directory di lavoro.
func DataDir() string {
	switch helper.GetEnv("DB_TYPE") {
	case "MYSQL", "POSTGRES":
		return "."
	}
	return filepath.Dir(sqlitePath(helper.GetEnv("DB_NAME")))
}

// DataDirSuCWD dice se DataDir() cade sulla directory di lavoro del processo
// invece che su un percorso stabile: succede con MySQL e Postgres, dove non
// c'è un file di database da cui ricavarla e DataDir ritorna ".". In quel
// caso un secret.key senza percorso esplicito segue la CWD, e un riavvio con
// CWD diversa non lo ritrova (vedi services/startup: fuori da Docker l'avvio
// si ferma invece di generarne uno nuovo in silenzio). Con SQLite la
// directory è quella del file del database, quindi stabile.
func DataDirSuCWD() bool {
	switch helper.GetEnv("DB_TYPE") {
	case "MYSQL", "POSTGRES":
		return true
	}
	return false
}

// hostLoopback dice se l'host del database accetta solo connessioni locali:
// vuoto (socket locale o default del driver), localhost, un IP di loopback
// (127.0.0.0/8, ::1) o un percorso di socket Unix. Serve a decidere il
// default di TLS verso il DB: su loopback resta opportunistico, verso un host
// remoto diventa sicuro per default.
func hostLoopback(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" || h == "localhost" {
		return true
	}
	// Postgres accetta un percorso di socket Unix come host.
	if strings.HasPrefix(h, "/") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func DatabaseConnection() *gorm.DB {
	host := helper.GetEnv("DB_HOST")
	port := helper.GetEnv("DB_PORT")
	user := helper.GetEnv("DB_USER")
	password := helper.GetEnv("DB_PASSWORD")
	dbName := helper.GetEnv("DB_NAME")
	dbType := helper.GetEnv("DB_TYPE")

	var db *gorm.DB
	var err error
	switch dbType {
	case "MYSQL":
		// tls=preferred usa TLS quando il server lo offre; DB_TLS=true lo
		// impone (con verifica del certificato), DB_TLS=false lo disattiva.
		// Sicuro per default: con un host non di loopback e DB_TLS non
		// impostato il default sale a "true", così il traffico verso un DB
		// remoto non degrada in chiaro né accetta un certificato qualunque.
		// L'operatore che vuole il vecchio comportamento opportunistico mette
		// DB_TLS=preferred (o false per spegnerlo). Su loopback resta
		// "preferred". In compose DB_TLS è sempre impostato (default false),
		// quindi questo ramo non tocca quei deploy.
		tls := helper.GetEnv("DB_TLS")
		if tls == "" {
			tls = "preferred"
			if !hostLoopback(host) {
				tls = "true"
				logger.LogInfo(fmt.Sprintf("DB_TLS non impostato e DB_HOST=%q non è loopback: impostato tls=true (TLS verificato). Per il vecchio comportamento opportunistico imposta DB_TLS=preferred, per disattivare TLS DB_TLS=false", host))
			}
		}
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=True&loc=Local&tls=%s", user, password, host, port, dbName, tls)
		db, err = gorm.Open(mysql.Open(dsn), &gorm.Config{})
		break
	case "POSTGRES":
		// sslmode=prefer usa TLS quando il server lo offre; DB_SSLMODE=require o
		// verify-full lo impongono, disable lo spegne. Sicuro per default: con
		// un host non di loopback e DB_SSLMODE non impostato il default sale a
		// "require", così il traffico verso un DB remoto non degrada in chiaro.
		// L'operatore che vuole il vecchio comportamento opportunistico mette
		// DB_SSLMODE=prefer (o disable per spegnere TLS; verify-full per
		// verificare anche il certificato). Su loopback resta "prefer". In
		// compose DB_SSLMODE è sempre impostato (default disable), quindi
		// questo ramo non tocca quei deploy.
		sslmode := helper.GetEnv("DB_SSLMODE")
		if sslmode == "" {
			sslmode = "prefer"
			if !hostLoopback(host) {
				sslmode = "require"
				logger.LogInfo(fmt.Sprintf("DB_SSLMODE non impostato e DB_HOST=%q non è loopback: impostato sslmode=require. Per il vecchio comportamento opportunistico imposta DB_SSLMODE=prefer, per disattivare TLS DB_SSLMODE=disable, per verificare il certificato DB_SSLMODE=verify-full", host))
			}
		}
		sqlInfo := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s", host, port, user, password, dbName, sslmode)

		db, err = gorm.Open(postgres.Open(sqlInfo), &gorm.Config{})
		break
	case "SQLITE":
		db, err = gorm.Open(sqlite.Open(sqliteDSN(dbName)), &gorm.Config{})
		break
	default:
		logger.LogInfo("run in default mode with SQLITE")
		db, err = gorm.Open(sqlite.Open(sqliteDSN(dbName)), &gorm.Config{})
	}

	if err != nil {
		logger.LogErrorWithLine(err, "error connecting to database")
		os.Exit(-1)
	}
	if dbType == "MYSQL" || dbType == "POSTGRES" {
		limitaPool(db)
	}

	return db
}

// limitaPool mette un tetto alle connessioni verso MySQL e Postgres. Senza,
// database/sql ne apre quante ne chiedono le goroutine (nodi in parallelo,
// trigger, API) e sotto carico il server rifiuta con "too many clients",
// anche per le altre applicazioni sullo stesso database. SQLite resta com'è:
// è un file, e il WAL con l'attesa sui lock regola già le scritture.
func limitaPool(db *gorm.DB) {
	sqlDB, err := db.DB()
	if err != nil {
		logger.LogErrorWithLine(err, "pool del database: impostazioni non applicate")
		return
	}
	aperte := interoDa("DB_MAX_OPEN_CONNS", 25)
	sqlDB.SetMaxOpenConns(aperte)
	sqlDB.SetMaxIdleConns(min(interoDa("DB_MAX_IDLE_CONNS", 10), aperte))
	sqlDB.SetConnMaxLifetime(time.Duration(interoDa("DB_CONN_MAX_LIFETIME_MIN", 30)) * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
}

// interoDa legge la variabile nome come intero positivo; vuota o non valida
// vale def.
func interoDa(nome string, def int) int {
	v := helper.GetEnv(nome)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		logger.LogInfo(fmt.Sprintf("%s=%q non è un intero positivo: uso %d", nome, v, def))
		return def
	}
	return n
}
