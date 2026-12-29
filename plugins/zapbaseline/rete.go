package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"go-va-continous-scanner/plugins/netguard"
)

// verificaRete risolve l'host e controlla ogni indirizzo con netguard, come
// controllo preventivo: il proxy rifiuterebbe comunque le connessioni.
var verificaRete = func(ctx context.Context, host string) error {
	if a, err := netip.ParseAddr(host); err == nil {
		return netguard.Verifica(a)
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutSonda)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return fmt.Errorf("risoluzione di %s fallita: nome inesistente", host)
		}
		return fmt.Errorf("risoluzione di %s fallita: %w", host, err)
	}
	for _, ip := range ips {
		if err := netguard.Verifica(ip); err != nil {
			return err
		}
	}
	return nil
}

// sonda apre una connessione TCP, attraverso netguard, alla porta del
// bersaglio: un sito che non risponde non e' un sito senza avvisi.
var sonda = func(ctx context.Context, host string, porta int) error {
	c, err := netguard.Dialer(timeoutSonda).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err != nil {
		return err
	}
	return c.Close()
}
