package main

import (
	"strings"
	"time"
)

// Risposta e' una risposta SMTP, anche su piu' righe.
type Risposta struct {
	Codice int
	Righe  []string
}

func (r Risposta) testo() string { return tronca(strings.Join(r.Righe, " | "), maxTesto) }

// InfoTLS e' l'esito di STARTTLS.
type InfoTLS struct {
	Versione  string
	Cipher    string
	Soggetto  string
	Emittente string
	Scadenza  time.Time
	Errore    string
}

// EsitoRelay e' l'esito del test di open relay.
type EsitoRelay struct {
	// Eseguito: il server ha dato una risposta definitiva (2xx o 5xx).
	Eseguito   bool
	Aperto     bool
	CodiceMail int
	CodiceRcpt int
	TestoRcpt  string
	Motivo     string
	// SuTLS: il test e' stato fatto sulla sessione cifrata.
	SuTLS bool
}

// Risultato e' cio' che il server ha dichiarato.
type Risultato struct {
	Banner       string
	CodiceBanner int
	Software     string
	// EHLO e' false se il server ha accettato solo HELO.
	EHLO           bool
	Estensioni     []string
	StartTLS       bool
	AuthPrimaTLS   []string
	AuthDopoTLS    []string
	Size           int64
	VRFYAnnunciato bool
	EXPNAnnunciato bool
	VRFY           *Risposta
	TLS            *InfoTLS
	Relay          *EsitoRelay
	// Completo: tutti i controlli richiesti sono stati fatti.
	Completo bool
	// Nota spiega perche' il dialogo si e' fermato prima.
	Nota string
}
