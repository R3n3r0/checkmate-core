package main

import (
	"context"
	"net"
	"sort"
	"sync"
)

// risolvi e' sostituibile nei test: nessuna query DNS vera durante i test.
var risolvi = func(ctx context.Context, nome string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, nome)
}

// risolviTutti risolve i nomi con al massimo n risoluzioni in parallelo.
func risolviTutti(ctx context.Context, elenco []*Sottodominio, n int) {
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, s := range elenco {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c, cancel := context.WithTimeout(ctx, timeoutRisoluzione)
			defer cancel()
			ind, err := risolvi(c, s.Nome)
			ok := err == nil && len(ind) > 0
			s.Risolto = &ok
			sort.Strings(ind)
			if len(ind) > maxIndirizziPerNome {
				ind = ind[:maxIndirizziPerNome]
			}
			if ind == nil {
				ind = []string{}
			}
			s.Indirizzi = ind
		}()
	}
	wg.Wait()
}
