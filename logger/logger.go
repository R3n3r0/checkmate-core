package logger

import (
	"os"
	"runtime"
	"sync"

	"github.com/sirupsen/logrus"
)

var (
	log   *logrus.Logger
	logMu sync.RWMutex
)

// newLogger costruisce un logger con la configurazione standard.
func newLogger() *logrus.Logger {
	l := logrus.New()
	l.SetFormatter(&logrus.JSONFormatter{
		PrettyPrint: true, // Opzione per la formattazione leggibile
	})
	l.SetLevel(logrus.InfoLevel)
	l.SetOutput(os.Stdout)
	return l
}

// InitLogger inizializza il logger
func InitLogger() {
	logMu.Lock()
	defer logMu.Unlock()
	log = newLogger()
}

// get restituisce il logger, inizializzandolo se necessario. Senza questa rete
// di sicurezza qualunque log emesso prima di InitLogger (o da un test che non
// la chiama) andrebbe in nil pointer dereference, facendo cadere il processo
// proprio mentre sta cercando di segnalare un errore.
func get() *logrus.Logger {
	logMu.RLock()
	l := log
	logMu.RUnlock()
	if l != nil {
		return l
	}

	logMu.Lock()
	defer logMu.Unlock()
	if log == nil {
		log = newLogger()
	}
	return log
}

// getCallerInfo restituisce informazioni sul chiamante (file e linea)
func getCallerInfo() (string, int) {
	_, file, line, ok := runtime.Caller(2) // Usa 2 per ottenere il chiamante di questa funzione
	if ok {
		return file, line
	}
	return "unknown", 0
}

// LogInfo registra un messaggio di log di livello Info
func LogInfoWithLine(message string) {
	file, line := getCallerInfo()
	get().WithFields(logrus.Fields{
		"file": file,
		"line": line,
	}).Info(message)
}

func LogInfo(message string) {
	get().Info(message)
}

func LogError(err error, message string) {
	get().WithError(err).Error(message)
}

func LogErrorWithoutErr(message string) {
	get().Error(message)
}

func LogDebug(message string) {
	get().Debug(message)
}

func LogDebugWithLine(message string) {
	file, line := getCallerInfo()
	get().WithFields(logrus.Fields{
		"file": file,
		"line": line,
	}).Debug(message)
}

// LogErrorWithLine LogError registra un messaggio di log di livello Error
func LogErrorWithLine(err error, message string) {
	file, line := getCallerInfo()
	get().WithFields(logrus.Fields{
		"file": file,
		"line": line,
	}).WithError(err).Error(message)
}

// GetLogger restituisce l'istanza del logger
func GetLogger() *logrus.Logger {
	return get()
}

func LogErrorAndBlock(err error, message string) {
	if err != nil {
		file, line := getCallerInfo()
		get().WithFields(logrus.Fields{
			"file": file,
			"line": line,
		}).WithError(err).Error(message)

		panic(err)
	}
}
