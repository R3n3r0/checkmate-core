package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

// URL delle fonti. Le variabili Env* le sostituiscono ed esistono per i
// test: non sono nella config del nodo, dove permetterebbero di indicare un
// server qualunque.
const (
	urlRIPEstat    = "https://stat.ripe.net/data"
	EnvURLRIPEstat = "NETBLOCK_RECON_RIPESTAT_URL"
	// urlBootstrap e' la cartella dei bootstrap RDAP di IANA (RFC 9224):
	// ipv4.json e ipv6.json.
	urlBootstrap    = "https://data.iana.org/rdap"
	EnvURLBootstrap = "NETBLOCK_RECON_RDAP_BOOTSTRAP_URL"

	sourceApp       = "checkmate"
	maxRispostaRIPE = 4 << 20
	maxPrefissiASN  = 5000
	durataHolder    = 24 * time.Hour
	maxHolderCache  = 10000
	durataBootstrap = 24 * time.Hour
	maxBootstrap    = 1 << 20
	maxRispostaRDAP = 1 << 20
	maxTestoRDAP    = 200
)

// adesso e' sostituibile nei test.
var adesso = time.Now

func pulisci(err error) string {
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || errors.Is(err, enrich.ErrTempo) {
		return "tempo scaduto"
	}
	return enrich.Tronca(s, 200)
}

// pulisciTesto toglie i caratteri di controllo dai testi delle fonti.
func pulisciTesto(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
