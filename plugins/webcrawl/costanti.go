package main

import (
	"crypto/x509"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

const (
	pagineDefault      = 100
	maxPagine          = 1000
	profonditaDefault  = 3
	maxProfondita      = 10
	perModelloDefault  = 50
	maxPerModello      = 200
	waybackDefault     = 500
	maxWayback         = 5000
	maxEsclusioni      = 50
	maxLunghezzaRegex  = 500
	pausaDefaultMs     = 200
	maxPausaMs         = 10000
	timeoutDefault     = 120 * time.Second
	timeoutMassimo     = 540 * time.Second
	timeoutRichiesta   = 15 * time.Second
	maxLunghezzaURL    = 4096
	userAgent          = "checkmate-web-crawl/0.1"
	portaPagina        = "page"
	maxEndpoint        = 2000
	maxScript          = 1000
	maxForm            = 500
	maxCampiForm       = 50
	maxAvvisi          = 50
	maxTitolo          = 200
	maxNomeCampo       = 100
	maxParametri       = 30
	maxRigheRobots     = 2000
	maxSitemap         = 10
	maxURLSitemap      = 10000
	maxPerPagina       = 2000
	maxCorpoPagina     = 2 << 20
	maxCorpoRobots     = 512 << 10
	maxCorpoSitemap    = 8 << 20
	maxSitemapEspansa  = 16 << 20
	maxCorpoWayback    = 8 << 20
	maxHeader          = 64 << 10
	maxRedirectStesso  = netguard.MaxRedirect
	minutoWayback      = time.Minute
	richiesteWaybackMn = 20
)

// Porta responses: cap pensati per non sforare il limite di un messaggio
// (DefaultMaxMessageBytes, 32 MiB). Il corpo di ogni risposta e' troncato e il
// totale ha un tetto; oltre, si smette di catturare e si avvisa.
const (
	portaRisposte     = "responses"
	risposteDefault   = 50
	maxRisposte       = 1000
	maxCorpoRisposta  = 256 << 10
	maxTotaleRisposte = 24 << 20
)

// radiciTLS sono le radici per la verifica dei certificati: nil = quelle di
// sistema. I test vi mettono il certificato di httptest.
var radiciTLS *x509.CertPool
