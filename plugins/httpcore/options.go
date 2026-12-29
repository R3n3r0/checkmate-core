package httpcore

import (
	"crypto/x509"
	"net/url"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// RedirectMode governa se e fin dove il client segue i redirect.
type RedirectMode int

const (
	// RedirectNessuno: nessun redirect, si ritorna l'ultima risposta (un 302
	// verso il login non e' la risorsa).
	RedirectNessuno RedirectMode = iota
	// RedirectStessaOrigine: si segue solo se schema, host e porta coincidono
	// con l'origine. E' la piu' stretta fra le modalita' che seguono: un
	// http -> https o un cambio di porta sono gia' un'altra origine e si
	// fermano all'ultima risposta.
	RedirectStessaOrigine
	// RedirectStessoHost: si segue solo se il redirect resta sullo stesso host
	// (http -> https compreso).
	RedirectStessoHost
	// RedirectStessoSito: si segue se host e destinazione condividono l'eTLD+1,
	// oppure se la destinazione e' nella CDNAllowlist.
	RedirectStessoSito
	// RedirectSegui: si segue ovunque, entro MaxRedirect e col controllo di
	// ambito di netguard.LimitaRedirect.
	RedirectSegui
	// RedirectScopo: si segue solo se Options.InAmbito dice che la destinazione
	// e' in ambito. L'ambito lo decide il chiamante (es. un insieme fisso di
	// host: eTLD+1 del sito piu' una CDN allowlist), non l'origine della
	// singola richiesta. Senza InAmbito non si segue nulla.
	RedirectScopo
)

// Options configura New. Lo zero value e' utilizzabile: i campi non impostati
// prendono i default. Limiter e Cache si creano una volta per run e si
// condividono fra i client (sono protetti da mutex).
type Options struct {
	RootCAs             *x509.CertPool // nil = radici di sistema; i test iniettano quelle di httptest.
	InsecureTLS         bool           // accetta certificati non validi (unico nolint:gosec).
	MaxHeaderBytes      int64          // tetto agli header di risposta.
	UserAgent           string         // User-Agent di default.
	RequestTimeout      time.Duration  // tetto di ogni singola richiesta (mai Client.Timeout).
	Redirect            RedirectMode
	MaxRedirect         int      // default netguard.MaxRedirect.
	MaxIdleConns        int      // pool: connessioni inattive totali.
	MaxIdleConnsPerHost int      // pool: connessioni inattive per host.
	CDNAllowlist        []string // host extra ammessi in RedirectStessoSito.
	// InAmbito decide, in RedirectScopo, se seguire un redirect verso target.
	// Vale un insieme deciso dal chiamante, indipendente dall'origine della
	// singola richiesta.
	InAmbito func(target *url.URL) bool
	Limiter  *HostLimiter
	Cache    *RunCache
	Retry    RetryPolicy
}

const (
	maxHeaderDefault           = 64 << 10
	uaDefault                  = "checkmate-httpcore/0.1"
	requestTimeoutDefault      = 15 * time.Second
	maxIdleConnsDefault        = 100
	maxIdleConnsPerHostDefault = 10
)

// conDefault riempie i campi non impostati con i valori di default.
func (o Options) conDefault() Options {
	if o.MaxHeaderBytes <= 0 {
		o.MaxHeaderBytes = maxHeaderDefault
	}
	if o.UserAgent == "" {
		o.UserAgent = uaDefault
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = requestTimeoutDefault
	}
	if o.MaxRedirect <= 0 {
		o.MaxRedirect = netguard.MaxRedirect
	}
	if o.MaxIdleConns <= 0 {
		o.MaxIdleConns = maxIdleConnsDefault
	}
	if o.MaxIdleConnsPerHost <= 0 {
		o.MaxIdleConnsPerHost = maxIdleConnsPerHostDefault
	}
	return o
}
