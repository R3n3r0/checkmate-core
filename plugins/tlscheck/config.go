package main

import (
	"crypto/x509"
	"regexp"
	"time"
)

type config struct {
	// Host, hostname o URL del servizio. Vuoto = preso dal dato in ingresso.
	Host string `json:"host"`
	// HostPath estrae l'host da un oggetto in ingresso (es. una riga di CSV).
	HostPath string `json:"host_path"`
	// Porta del servizio TLS. Default 443, o quella della URL se indicata.
	Porta int `json:"port"`
	// SNI da presentare al server. Vuoto = l'host, se non e' un indirizzo IP.
	SNI string `json:"sni"`
	// TimeoutMs per ciascun handshake (sono fino a tre). Default 10000.
	TimeoutMs int `json:"timeout_ms"`
	// GiorniAvviso: sotto questa soglia la scadenza diventa medium. Default 30.
	GiorniAvviso int `json:"warn_days"`
}

// Tetti ai valori della configurazione: valori fuori scala si rifiutano invece
// di ridurli in silenzio, come in port-scan.
const (
	portaDefault     = 443
	timeoutDefault   = 10 * time.Second
	maxTimeoutMs     = 120000
	avvisoDefault    = 30
	maxGiorniAvviso  = 3650
	maxLunghezzaNome = 253
	// maxCatena e' quanti certificati della catena si riportano nel risultato:
	// un server puo' mandarne quanti vuole, ma oltre una manciata e' rumore.
	maxCatena = 10
	// minBitRSA e minBitEC sono le dimensioni sotto le quali una chiave e'
	// considerata debole.
	minBitRSA = 2048
	minBitEC  = 256
)

// Kind dei finding prodotti.
const (
	kindCertificato = "tls-certificate"
	kindProtocollo  = "tls-protocol"
)

// nomeValido ammette un hostname DNS (anche con underscore, che si trova nei
// nomi interni) e nient'altro: niente spazi, slash o caratteri di controllo.
var nomeValido = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)

// radiciDiSistema sono le radici contro cui si verifica la catena: nil vuol dire
// quelle del sistema. I test la sostituiscono con una CA generata al volo.
var radiciDiSistema *x509.CertPool

// adesso e' sostituibile nei test che verificano le soglie di scadenza.
var adesso = time.Now
