package main

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// scansiona prova le porte in parallelo. Il parallelismo e' limitato da un
// semaforo e non da una goroutine per porta: su /16 di porte sarebbero decine
// di migliaia di socket aperti insieme, e il kernel li rifiuterebbe.
func scansiona(ctx context.Context, host string, porte []int, par int, timeout time.Duration, ritentativi int) ([]int, int) {
	sem := make(chan struct{}, par)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var aperte []int
	risposte := 0

	for _, p := range porte {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(porta int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			aperta, risposta := provaPorta(ctx, host, porta, timeout, ritentativi)
			mu.Lock()
			if aperta {
				aperte = append(aperte, porta)
			}
			if risposta {
				risposte++
			}
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Ints(aperte)
	return aperte, risposte
}

// provaPorta dice se la porta è aperta e se l'host ha risposto: una
// connessione riuscita o rifiutata è una risposta, un timeout o un blocco di
// netguard no.
func provaPorta(ctx context.Context, host string, porta int, timeout time.Duration, ritentativi int) (aperta, risposta bool) {
	indirizzo := net.JoinHostPort(host, strconv.Itoa(porta))
	for tentativo := 0; tentativo <= ritentativi; tentativo++ {
		if ctx.Err() != nil {
			return false, false
		}
		// netguard: niente scansioni verso i metadata cloud o il link-local
		// (e, con NETGUARD_BLOCK_PRIVATE, verso le reti private). Una porta
		// bloccata risulta chiusa.
		conn, err := netguard.Dialer(timeout).DialContext(ctx, "tcp", indirizzo)
		if err == nil {
			_ = conn.Close()
			return true, true
		}
		// Un rifiuto esplicito e' una risposta definitiva: la porta e' chiusa e
		// riprovare non cambierebbe nulla. Si ritenta solo sui timeout.
		if !errTimeout(err) {
			return false, rifiutata(err)
		}
	}
	return false, false
}

// rifiutata dice se la connessione è stata rifiutata dall'host (RST): la
// prova che l'host c'è, anche se la porta è chiusa.
func rifiutata(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused")
}

func errTimeout(err error) bool {
	var ne net.Error
	if ok := asNetError(err, &ne); ok {
		return ne.Timeout()
	}
	return false
}

func asNetError(err error, target *net.Error) bool {
	for err != nil {
		if ne, ok := err.(net.Error); ok {
			*target = ne
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
