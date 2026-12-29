package main

// L'ALLOWLIST FISSA dei controlli non distruttivi, implementati qui in Go.
// Questa è la garanzia NEL CODICE del confine non distruttivo e del bersaglio:
//
//   - eseguiControllo esegue SOLO i controlli di questa allowlist. Un nome
//     fuori (scelto dal modello o dai dati) non apre nessuna connessione:
//     Esito.Eseguito resta falso.
//   - ogni controllo ricava host e porta SOLO dal finding (hostDi/portaDi/urlDi):
//     non esiste un percorso che contatti un bersaglio scelto dal modello.
//   - nessun controllo invia payload scelti dal modello: il marcatore di
//     "reflected" lo genera il plugin con crypto/rand ed è alfanumerico (mai
//     codice o script); "banner" confronta una sottostringa LETTERALE (niente
//     regex, niente ReDoS); gli altri non inviano dati applicativi.
//   - ogni connessione passa da netguard (Client/Dialer): gli ambiti del team
//     la confinano.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// Nomi dei controlli dell'allowlist.
const (
	ctrlHeader       = "header"
	ctrlReflected    = "reflected"
	ctrlBanner       = "banner"
	ctrlReachability = "reachability"
	ctrlX11          = "x11"

	userAgent  = "checkmate-poc-verify/0.1"
	maxX11Dati = 4096

	esitoConfermato = "confermato"
	esitoSmentito   = "non confermato"
	esitoNonEseg    = "non eseguito"
)

// allowlist sono i soli controlli che il plugin sa eseguire. Il valore è la
// funzione che li esegue; la mappa è la frontiera: ciò che non è qui non parte.
var allowlist = map[string]func(context.Context, parametri, plugincontract.Finding, Scelta) (bool, string, map[string]any, error){
	ctrlHeader:       controlloHeader,
	ctrlReflected:    controlloReflected,
	ctrlBanner:       controlloBanner,
	ctrlReachability: controlloReachability,
	ctrlX11:          controlloX11,
}

// errSenzaBersaglio: dall'asset del finding non si ricava un bersaglio utile
// per il controllo scelto.
var errSenzaBersaglio = errors.New("asset senza un bersaglio utile per il controllo")

// Esito è il risultato deterministico di una verifica.
type Esito struct {
	Controllo  string         // il controllo richiesto (anche se fuori allowlist)
	Eseguito   bool           // vero se un controllo dell'allowlist è stato eseguito
	Confermato bool           // esito deterministico: il problema è stato confermato
	Esito      string         // esitoConfermato | esitoSmentito | esitoNonEseg
	Motivo     string         // perché non eseguito o non confermato
	Bersaglio  string         // host/URL contattato (sempre derivato dall'asset)
	Prova      map[string]any // dati raccolti
}

// eseguiControllo è l'unico punto che esegue una verifica. Un controllo fuori
// dall'allowlist viene rifiutato senza toccare la rete.
func eseguiControllo(ctx context.Context, p parametri, f plugincontract.Finding, s Scelta) Esito {
	nome := strings.ToLower(strings.TrimSpace(s.Controllo))
	e := Esito{Controllo: nome}
	fn, ok := allowlist[nome]
	if !ok {
		e.Esito = esitoNonEseg
		e.Motivo = fmt.Sprintf("controllo %q fuori dall'allowlist dei controlli non distruttivi: nessuna connessione aperta", findingkit.Tronca(nome, 60))
		return e
	}
	confermato, bersaglio, prova, err := fn(ctx, p, f, s)
	e.Eseguito = true
	e.Bersaglio = bersaglio
	e.Prova = prova
	if err != nil {
		e.Esito = esitoSmentito
		e.Motivo = netguard.SenzaURL(err).Error()
		return e
	}
	e.Confermato = confermato
	if confermato {
		e.Esito = esitoConfermato
	} else {
		e.Esito = esitoSmentito
	}
	return e
}
