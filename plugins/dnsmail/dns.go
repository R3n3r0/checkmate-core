package main

import (
	"context"
	"errors"
	"net"
	"time"
)

// tipoCAA e' il tipo di record CAA (RFC 8659), che net.Resolver non conosce.
const tipoCAA = 257

// RecordCAA e' un record CAA: flag, tag (issue, issuewild, iodef) e valore.
type RecordCAA struct {
	Flag   uint8  `json:"flag"`
	Tag    string `json:"tag"`
	Valore string `json:"value"`
}

// risolutore e' cio' che serve al plugin del DNS. I nomi arrivano senza punto
// finale; l'implementazione li tratta come assoluti.
type risolutore interface {
	LookupTXT(ctx context.Context, nome string) ([]string, error)
	LookupMX(ctx context.Context, nome string) ([]*net.MX, error)
	// LookupCAA ritorna errCAANonDisponibile se non c'e' un server a cui
	// chiedere (resolver di sistema non noto, es. su Windows).
	LookupCAA(ctx context.Context, nome string) ([]RecordCAA, error)
}

// errCAANonDisponibile: la verifica CAA non si puo' fare, e non e' un errore
// transitorio del DNS.
var errCAANonDisponibile = errors.New("CAA non verificabile: nessun resolver noto, indicarne uno in configurazione")

// nuovoRisolutore e' sostituibile nei test.
var nuovoRisolutore = func(resolver string, timeout time.Duration) risolutore {
	return nuovoRisolutoreRete(resolver, timeout)
}
