package main

import (
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/netguard"
	"net"
	"strconv"
	"time"
)

// socket apre un socket UDP connesso, attraverso netguard.
func socket(ctx context.Context, o opzioni) (net.Conn, func(), error) {
	indirizzo := net.JoinHostPort(o.Host, strconv.Itoa(o.Porta))
	conn, err := netguard.Dialer(o.Timeout).DialContext(ctx, "udp", indirizzo)
	if err != nil {
		return nil, nil, fmt.Errorf("apertura del socket verso %s fallita: %w", indirizzo, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	return conn, func() { stop(); conn.Close() }, nil
}

// errRifiutato segnala l'ICMP port unreachable.
var errRifiutato = errors.New("porta chiusa")

// scambia manda pkt e passa ogni datagramma ricevuto ad accetta finche' questa
// non ritorna true, con i ritentativi. Ritorna false se non c'e' risposta.
func scambia(ctx context.Context, conn net.Conn, o opzioni, tentativi int, pkt func() []byte, accetta func([]byte) bool) (bool, error) {
	buf := make([]byte, maxPacchetto)
	for t := 0; t < tentativi; t++ {
		if ctx.Err() != nil {
			return false, nil
		}
		if _, err := conn.Write(pkt()); err != nil {
			return false, errRifiutato
		}
		conn.SetReadDeadline(time.Now().Add(o.Timeout))
		for i := 0; i < 16; i++ {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() || ctx.Err() != nil {
					break
				}
				return false, errRifiutato
			}
			if accetta(buf[:n]) {
				return true, nil
			}
		}
	}
	return false, nil
}
