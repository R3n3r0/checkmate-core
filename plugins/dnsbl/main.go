// dnsbl-check controlla IP e domini contro liste DNSBL (DNS blocklist):
// per un IP 192.0.2.1 e la lista zen.spamhaus.org si risolve
// 1.2.0.192.zen.spamhaus.org; una risposta 127.0.0.x vuol dire "elencato",
// NXDOMAIN "non elencato". Gli IPv6 si interrogano in formato nibble (32 cifre
// esadecimali al contrario), i domini (liste come dbl.spamhaus.org) per nome.
//
// I codici di risposta si interpretano: per Spamhaus SBL, CSS, XBL, DROP, PBL
// e le categorie della DBL; 127.255.255.x (e 127.0.1.255 per la DBL) sono gli
// errori di Spamhaus ("query rifiutata", "resolver pubblico/aperto", "troppe
// query") e NON valgono come elencato: rendono il controllo incompleto.
//
// Le query DNS passano da un net.Resolver che dialoga con il Dialer di
// netguard. Il resolver e' sostituibile (i test ne usano uno finto).
//
// I finding (kind "reputation", key "dnsbl/<lista>") sono del plugin; i
// finding in ingresso passano a valle invariati. Se anche una sola query
// fallisce o viene rifiutata, l'uscita findings manca (vedi plugins/enrich).
package main

import (
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/enrich"
)

const (
	kind               = "reputation"
	maxListe           = 20
	maxAssetDefault    = 100
	maxAssetMassimo    = 1000
	parallDefault      = 8
	parallMassimo      = 32
	queryTimeoutDef    = 3000
	queryTimeoutMax    = 10000
	maxIPPerNome       = 4
	riferimentoSpamhau = "https://check.spamhaus.org/"
)

var (
	listeIPDefault      = []string{"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org"}
	listeDominioDefault = []string{"dbl.spamhaus.org"}
)

type config struct {
	ListeIP      []string `json:"ip_lists"`
	ListeDominio []string `json:"domain_lists"`
	// RisolviNomi: per gli asset che sono nomi, controlla anche i loro IP
	// (al massimo 4) sulle liste di IP.
	RisolviNomi  bool `json:"resolve_hostnames"`
	MaxAsset     int  `json:"max_assets"`
	Parallelismo int  `json:"concurrency"`
	QueryTimeout int  `json:"query_timeout_ms"`
	TimeoutMs    int  `json:"timeout_ms"`
}

// Risolutore e' la parte di net.Resolver che serve. I test lo sostituiscono.
type Risolutore = enrich.Risolutore

// nuovoRisolutore e' il resolver di produzione: quello puro di Go, con le
// connessioni verso i server DNS che passano da netguard.
var nuovoRisolutore = enrich.RisolutoreNetguard

type dnsbl struct{}

func main() { serve.Serve(dnsbl{}) }
