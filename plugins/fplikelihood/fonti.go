package main

import (
	"sync"
	"time"
)

// Fonti. Le URL predefinite sono quelle pubbliche dei tre progetti; le
// variabili Env* le sostituiscono ed esistono per i test e per un mirror
// interno dell'operatore. Non sono nella config del nodo: chi modifica un
// workflow potrebbe dirottare le richieste verso un proprio server.
const (
	urlDebian = "https://security-tracker.debian.org/tracker/data/json"
	urlUbuntu = "https://api.osv.dev/v1/vulns"
	urlRedHat = "https://security.access.redhat.com/data/csaf/v2/vex"

	EnvURLDebian = "FP_LIKELIHOOD_DEBIAN_URL"
	EnvURLUbuntu = "FP_LIKELIHOOD_UBUNTU_URL"
	EnvURLRedHat = "FP_LIKELIHOOD_REDHAT_URL"

	fonteDebian = "debian"
	fonteUbuntu = "ubuntu"
	fonteRedHat = "redhat"

	// Il JSON del Debian tracker e' un unico bundle con tutte le CVE di
	// tutti i pacchetti (decine di MiB): si legge in streaming, un pacchetto
	// alla volta, entro questo tetto.
	maxBundleDebian = 512 << 20
	maxRecordUbuntu = 4 << 20
	// I VEX del kernel superano i 10 MiB.
	maxRecordRedHat = 64 << 20
	paralleli       = 4
	maxPacchettiCVE = 64
	maxFixPerStato  = 16
	maxCampoFonte   = 128
	vecchiaMax      = 30 * 24 * time.Hour
	maxCacheVoci    = 20000
	userAgent       = "checkmate-fp-likelihood/0.1"
)

// adesso e' l'orologio; i test lo sostituiscono.
var adesso = func() time.Time { return time.Now().UTC() }

// Stati di un pacchetto in una release, secondo la fonte.
const (
	statoNonAffetto = "na"    // mai vulnerabile in quella release
	statoCorretto   = "fixed" // corretto dalla versione in Fix
	statoAperto     = "open"  // vulnerabile, nessuna correzione
	statoIndefinito = "und"   // in analisi, o non deciso
)

// StatoPacchetto e' lo stato di un pacchetto sorgente in una release.
type StatoPacchetto struct {
	Stato string   `json:"s"`
	Fix   []string `json:"f,omitempty"`
	// Nota: l'urgenza del Debian tracker, "no_fix_planned" di Red Hat...
	Nota string `json:"n,omitempty"`
}

// DatiCVE e' cio' che una fonte dice di una CVE, ridotto all'essenziale:
// pacchetto sorgente → release → stato. Release e' il numero della
// distribuzione: "12" per Debian, "22.04" (o "pro:22.04") per Ubuntu, "9"
// per Red Hat.
type DatiCVE struct {
	// Trovata: la fonte ha un record per la CVE. Un record assente non dice
	// nulla sulla CVE (non ancora analizzata, o non pertinente).
	Trovata   bool                                 `json:"t"`
	Pacchetti map[string]map[string]StatoPacchetto `json:"p,omitempty"`
	// Letto e' il momento del download, in secondi Unix.
	Letto int64 `json:"l"`
}

// --- cache ----------------------------------------------------------------

// La cache vive nel processo (il plugin subprocess resta in vita fra le
// esecuzioni) e nello stato persistente del nodo, cosi' sopravvive a un
// riavvio senza riscaricare il bundle.
var (
	muCache sync.Mutex
	cache   = map[string]DatiCVE{} // fonte + "|" + CVE
)

func chiaveCache(fonte, cve string) string { return fonte + "|" + cve }

// dallaCache ritorna la voce se e' piu' giovane di ttl. vecchia dice che c'e'
// una voce scaduta ma ancora usabile come ripiego (meno di 30 giorni).
func dallaCache(fonte, cve string, ttl time.Duration) (d DatiCVE, fresca, vecchia bool) {
	muCache.Lock()
	defer muCache.Unlock()
	d, ok := cache[chiaveCache(fonte, cve)]
	if !ok {
		return d, false, false
	}
	eta := adesso().Sub(time.Unix(d.Letto, 0))
	return d, eta < ttl, eta < vecchiaMax
}

func inCache(fonte, cve string, d DatiCVE) {
	muCache.Lock()
	defer muCache.Unlock()
	if len(cache) >= maxCacheVoci {
		cache = map[string]DatiCVE{}
	}
	cache[chiaveCache(fonte, cve)] = d
}

// azzeraCache dimentica la cache del processo (per i test).
func azzeraCache() {
	muCache.Lock()
	cache = map[string]DatiCVE{}
	muCache.Unlock()
}
