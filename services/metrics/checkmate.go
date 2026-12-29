package metrics

import "context"

// Le metriche di processo di checkmate. Stanno in un registro di package
// perché le aggiornano pezzi lontani fra loro (engine dei flow, pluginhost,
// middleware HTTP) che non si passano oggetti in comune: il registro è il
// punto d'incontro, e GET /metrics lo scrive insieme ai valori letti dal
// database (vedi controller.SystemController.Metrics).

// Predefinito è il registro delle metriche del server.
var Predefinito = NuovoRegistro()

// bucketRun sono i limiti, in secondi, dell'istogramma della durata dei run:
// da pochi secondi (un controllo HTTP) a un'ora (il tetto di un run).
var bucketRun = []float64{1, 5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600}

// bucketHTTP sono i limiti, in secondi, dell'istogramma delle richieste HTTP.
// POST /workflows/:id/run è sincrona e può durare minuti: per questo la coda
// arriva a 300 secondi.
var bucketHTTP = []float64{0.005, 0.025, 0.1, 0.25, 1, 2.5, 10, 30, 120, 300}

var (
	// RunConclusi conta i run arrivati in fondo da questo avvio, per stato
	// (SUCCESS, FAILED o WAITING) e origine (manual, cron, resume, approval).
	RunConclusi = Predefinito.NuovoContatore("checkmate_runs_finished_total",
		"Run di workflow conclusi da questo avvio, per stato e origine.", "status", "trigger")
	// DurataRun misura quanto dura un run, per stato.
	DurataRun = Predefinito.NuovoIstogramma("checkmate_run_duration_seconds",
		"Durata dei run di workflow conclusi, in secondi, per stato.", bucketRun, "status")
	// EsecuzioniNodo conta le esecuzioni dei plugin dentro i run, per ID del
	// plugin ("nome@runtime") e stato (SUCCESS o FAILED). I nodi saltati e
	// quelli riusati da una ripresa non sono esecuzioni e non contano.
	EsecuzioniNodo = Predefinito.NuovoContatore("checkmate_node_executions_total",
		"Esecuzioni di nodi (plugin) nei run, per plugin e stato.", "plugin", "status")
	// GuastiSandbox conta i guasti del processo isolato di un plugin
	// subprocess, per nome del plugin e motivo (vedi le costanti Guasto*).
	GuastiSandbox = Predefinito.NuovoContatore("checkmate_plugin_sandbox_failures_total",
		"Guasti del processo isolato dei plugin subprocess, per plugin e motivo.", "plugin", "reason")
	// RichiesteHTTP conta le richieste HTTP per metodo, template della route
	// (es. /api/workflows/:id, mai il percorso grezzo) e codice di stato.
	RichiesteHTTP = Predefinito.NuovoContatore("checkmate_http_requests_total",
		"Richieste HTTP, per metodo, template della route e stato.", "method", "route", "status")
	// DurataHTTP misura la durata delle richieste HTTP, per metodo e
	// template della route.
	DurataHTTP = Predefinito.NuovoIstogramma("checkmate_http_request_duration_seconds",
		"Durata delle richieste HTTP in secondi, per metodo e template della route.", bucketHTTP, "method", "route")
)

// Motivi di GuastiSandbox: un insieme chiuso, così la label non cresce.
const (
	// GuastoAvvio: il processo non parte o non completa l'handshake
	// (rootfs, privilegi, binario cambiato, timeout di avvio).
	GuastoAvvio = "start"
	// GuastoBackoff: il riavvio è rimandato dopo terminazioni ripetute.
	GuastoBackoff = "backoff"
	// GuastoUscita: il processo è morto fra una chiamata e l'altra (crash,
	// RLIMIT_CPU, OOM del cgroup).
	GuastoUscita = "exit"
	// GuastoTimeout: la chiamata è scaduta o è stata annullata e il
	// processo è stato ucciso.
	GuastoTimeout = "timeout"
	// GuastoMessaggio: la risposta supera il limite di dimensione.
	GuastoMessaggio = "message_too_large"
	// GuastoProtocollo: risposta illeggibile o stdio chiuso a metà chiamata.
	GuastoProtocollo = "protocol"
)

// Origini dei run per RunConclusi.
const (
	OrigineManuale = "manual"
	OrigineCron    = "cron"
	OrigineRipresa = "resume"
	// OrigineApprovazione: il run prosegue dopo la decisione (o la scadenza)
	// di un approval-gate.
	OrigineApprovazione = "approval"
)

type chiaveOrigine struct{}

// ConOrigine segna ctx con l'origine del run che vi verrà lanciato: lo usa lo
// scheduler per i run del cron. Senza segno un run è manuale.
func ConOrigine(ctx context.Context, origine string) context.Context {
	return context.WithValue(ctx, chiaveOrigine{}, origine)
}

// OrigineDi ritorna l'origine segnata in ctx, OrigineManuale se non c'è.
func OrigineDi(ctx context.Context) string {
	if o, ok := ctx.Value(chiaveOrigine{}).(string); ok && o != "" {
		return o
	}
	return OrigineManuale
}
