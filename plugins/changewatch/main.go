// change-watch sorveglia oggetti che non dovrebbero cambiare senza preavviso:
// il certificato TLS (o la sola chiave pubblica) di un servizio, l'insieme dei
// record DNS di un nome (A, AAAA, CNAME, MX, NS, TXT) e il contenuto di una
// pagina web, con la possibilita' di ignorarne le parti dinamiche.
//
// Un plugin non ha memoria fra un run e l'altro, quindi lo stato sta fuori:
//
//   - le impronte attese ("pin") sono in configurazione (expected) o arrivano
//     da un nodo a monte sulla porta expected. Se l'impronta osservata non e'
//     fra quelle attese il plugin emette su changed, e solo allora: come il
//     drift di baseline-diff, un alert o un notify collegati partono solo
//     quando qualcosa e' cambiato;
//   - per ogni oggetto osservato emette un finding change-watch, con l'oggetto
//     nella Key e l'impronta (abbreviata) nel titolo. L'host registra un
//     evento "cambiato" quando il titolo cambia: anche senza pin, lo storico
//     dei finding dice quando l'oggetto e' cambiato.
//
// Tutte le connessioni (TLS, HTTP, resolver indicato in configurazione)
// passano da netguard.
package main

import (
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Watches sono gli oggetti da sorvegliare.
	Watches []watch `json:"watches"`
	// Resolver "ip:porta" per gli oggetti dns. Vuoto = resolver di sistema.
	Resolver string `json:"resolver"`
	// GravitaCambio dei finding di un oggetto cambiato. Default medium.
	GravitaCambio string `json:"drift_severity"`
	// MaxByte letti di una pagina web. Default 1 MiB.
	MaxByte int `json:"max_body_bytes"`
	// TimeoutOggettoMs di ogni osservazione. Default 10000.
	TimeoutOggettoMs int `json:"watch_timeout_ms"`
	// TimeoutMs dell'intero nodo. Default 60000.
	TimeoutMs int `json:"timeout_ms"`
}

// watch e' un oggetto sorvegliato.
type watch struct {
	// ID e' la Key del finding. Vuoto = ricavato da tipo e bersaglio.
	ID string `json:"id"`
	// Tipo: tls, dns, http.
	Tipo string `json:"type"`
	// Bersaglio: host[:porta] o URL per tls, nome per dns, URL per http.
	Bersaglio string `json:"target"`
	// Attese sono le impronte SHA-256 ammesse (esadecimale).
	Attese []string `json:"expected"`

	// Porta TLS. Vuoto = quella del bersaglio, altrimenti 443.
	Porta int `json:"port"`
	// SNI presentato al server. Vuoto = l'host, se non e' un IP.
	SNI string `json:"sni"`
	// ImprontaDi: "certificate" (default) o "public-key". La chiave pubblica
	// resta uguale ai rinnovi che non cambiano chiave.
	ImprontaDi string `json:"fingerprint_of"`

	// Record DNS da sorvegliare. Vuoto = tutti quelli supportati.
	Record []string `json:"records"`

	// Ignora sono espressioni regolari (RE2) le cui corrispondenze si tolgono
	// dalla pagina prima di calcolarne l'impronta.
	Ignora []string `json:"ignore"`
	// TLSInsicuro accetta un certificato non valido sulla pagina https.
	TLSInsicuro bool `json:"insecure_tls"`
}

const (
	timeoutDefault        = 60 * time.Second
	timeoutOggettoDefault = 10 * time.Second
	maxTimeoutMs          = 120000
	maxTimeoutOggettoMs   = 60000
	maxWatch              = 50
	maxAttese             = 10
	maxIgnora             = 20
	maxLunghezzaRegex     = 500
	maxByteDefault        = 1 << 20
	maxByteLimite         = 8 << 20
	maxLunghezzaID        = 200
	// parallelo sono le osservazioni contemporanee.
	parallelo = 4
	// cifreTitolo sono le cifre dell'impronta citate nel titolo.
	cifreTitolo = 16
)

const kindChangeWatch = "change-watch"

// tipiRecord sono i record DNS sorvegliabili, nell'ordine canonico.
var tipiRecord = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT"}

var idValido = regexp.MustCompile(`^[A-Za-z0-9._:/@,+=\-]+$`)

type changewatch struct{}

var Plugin plugincontract.Plugin = changewatch{}

func main() { serve.Serve(Plugin) }
