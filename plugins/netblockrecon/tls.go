package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

const maxNomiTLS = 50

// esitoTLS e' cio' che un handshake ha detto di un indirizzo.
type esitoTLS struct {
	Porta     int      `json:"port"`
	Riuscito  bool     `json:"ok"`
	Nomi      []string `json:"names,omitempty"`
	Emittente string   `json:"issuer,omitempty"`
}

// stretta apre un handshake TLS verso ip:porta e ritorna il certificato del
// server. Sostituibile nei test.
var stretta = func(ctx context.Context, ip netip.Addr, porta int, timeout time.Duration) (*tlsCert, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := netguard.Dialer(timeout)
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(porta)).String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Nessun SNI e nessuna verifica: si vuole il certificato di default
	// dell'indirizzo, non stabilire una sessione fidata. Nessun dato
	// applicativo viene inviato.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // solo lettura del certificato
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	defer tc.Close()
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil, errors.New("nessun certificato")
	}
	x := st.PeerCertificates[0]
	nomi := x.DNSNames
	if len(nomi) == 0 && x.Subject.CommonName != "" {
		nomi = []string{x.Subject.CommonName}
	}
	return &tlsCert{Nomi: nomi, Emittente: x.Issuer.String()}, nil
}

// tlsCert e' la parte del certificato che serve.
type tlsCert struct {
	Nomi      []string
	Emittente string
}
