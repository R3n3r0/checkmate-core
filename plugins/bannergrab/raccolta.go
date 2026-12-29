package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Esito e' cio' che una porta ha mostrato.
type Esito struct {
	Porta    int
	Stato    string // open, closed, filtered
	Sonda    string // "http-head" se si e' mandato HEAD /
	Banner   string
	Servizio string
	Prodotto string
	Versione string
}

// Raccogli interroga le porte con parallelismo limitato.
func Raccogli(ctx context.Context, o opzioni) ([]Esito, error) {
	esiti := make([]Esito, len(o.Porte))
	errs := make([]error, len(o.Porte))
	sem := make(chan struct{}, o.Parallelismo)
	var wg sync.WaitGroup
	for i, p := range o.Porte {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			esiti[i], errs[i] = Afferra(ctx, o, p)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("interrogazione di %s interrotta: %w", o.Host, err)
	}
	return esiti, nil
}

// Afferra legge il banner di una porta.
func Afferra(ctx context.Context, o opzioni, porta int) (Esito, error) {
	e := Esito{Porta: porta}
	indirizzo := net.JoinHostPort(o.Host, strconv.Itoa(porta))
	conn, err := netguard.Dialer(o.Timeout).DialContext(ctx, "tcp", indirizzo)
	if err != nil {
		if errors.Is(err, netguard.ErrBloccato) {
			return e, fmt.Errorf("connessione a %s: %w", indirizzo, err)
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			e.Stato = "filtered"
		} else {
			e.Stato = "closed"
		}
		return e, nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	e.Stato = "open"

	dati := leggi(conn, o.Attesa)
	if len(dati) == 0 && o.HTTP[porta] {
		e.Sonda = "http-head"
		conn.SetWriteDeadline(time.Now().Add(o.Attesa))
		if _, err := io.WriteString(conn, richiestaHEAD(o.Host, porta)); err == nil {
			dati = leggi(conn, o.Attesa)
		}
	}
	if len(dati) == 0 {
		return e, nil
	}
	e.Servizio, e.Prodotto, e.Versione, e.Banner = Riconosci(dati, porta)
	return e, nil
}

// leggi accumula fino a maxBanner byte: aspetta al massimo attesa per i primi,
// poi codaBanner per eventuali segmenti successivi.
func leggi(conn net.Conn, attesa time.Duration) []byte {
	buf := make([]byte, maxBanner)
	n := 0
	conn.SetReadDeadline(time.Now().Add(attesa))
	for n < len(buf) {
		k, err := conn.Read(buf[n:])
		n += k
		if err != nil {
			break
		}
		if k > 0 {
			conn.SetReadDeadline(time.Now().Add(codaBanner))
		}
	}
	return buf[:n]
}

func richiestaHEAD(host string, porta int) string {
	h := host
	if _, err := netip.ParseAddr(host); err == nil && strings.Contains(host, ":") {
		h = "[" + host + "]"
	}
	if porta != 80 {
		h += ":" + strconv.Itoa(porta)
	}
	return "HEAD / HTTP/1.0\r\nHost: " + h + "\r\nUser-Agent: checkmate-banner-grab\r\nAccept: */*\r\nConnection: close\r\n\r\n"
}
