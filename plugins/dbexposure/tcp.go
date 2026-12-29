package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// connetti apre una connessione TCP attraverso netguard. La deadline della
// connessione segue quella del contesto, e l'annullamento del contesto
// sblocca anche una lettura in corso.
func connetti(ctx context.Context, host string, porta int) (net.Conn, func(), error) {
	timeout := timeoutDefault
	if d, ok := ctx.Deadline(); ok {
		timeout = time.Until(d)
	}
	conn, err := netguard.Dialer(timeout).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err != nil {
		return nil, nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	return conn, func() { stop(); conn.Close() }, nil
}

// leggiRiga legge fino a '\n', al massimo maxRiga byte.
func leggiRiga(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			break
		}
		b = append(b, c)
		if len(b) > maxRiga {
			return "", errors.New("riga oltre il limite")
		}
	}
	return strings.TrimRight(string(b), "\r"), nil
}
