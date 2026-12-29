package startup

import (
	"fmt"
	"strconv"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
)

// rateLimitAvviiDefault è il numero di default di avvii di esecuzione per
// minuto per principal (POST run, run-assets, resume, plugins/execute e la
// prova LLM). È alto apposta: non ostacola l'uso normale né i test di
// integrazione, ma toglie l'avvio illimitato di esecuzioni a un singolo
// principal. RATE_LIMIT_AVVII_PER_MINUTO=0 lo disattiva.
const rateLimitAvviiDefault = 120

// leggiInteroEnv legge una variabile d'ambiente intera, con un default se è
// assente e un intervallo ammesso. Un valore fuori intervallo o non numerico
// blocca l'avvio, come per gli altri parametri numerici (vedi
// TRIGGER_ASSET_CONCURRENCY, RUN_OUTPUT_*).
func leggiInteroEnv(nome string, def, min, max int) int {
	v := helper.GetEnv(nome)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		logger.LogErrorAndBlock(fmt.Errorf("%s=%q: serve un intero fra %d e %d", nome, v, min, max), "configurazione non valida")
	}
	return n
}
