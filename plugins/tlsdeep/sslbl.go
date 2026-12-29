package main

// SSLBL: lo SHA-1 del certificato contro la SSL Blacklist di abuse.ch, che
// elenca i certificati usati da server di comando e controllo di malware.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

var (
	muSSLBL    sync.Mutex
	sslbl      map[string]string // sha1 -> motivo
	sslblLetto time.Time
	adessoSSL  = time.Now
)

// elencoSSLBL scarica (o prende dalla cache del processo) la SSL Blacklist.
// chiave e' l'Auth-Key di abuse.ch, facoltativa.
func elencoSSLBL(ctx context.Context, chiave string) (map[string]string, error) {
	muSSLBL.Lock()
	defer muSSLBL.Unlock()
	if sslbl != nil && adessoSSL().Sub(sslblLetto) < ttlSSLBL {
		return sslbl, nil
	}
	base, err := enrich.BaseURL(envSSLBL, urlSSLBL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil, fmt.Errorf("URL della SSLBL non valida")
	}
	req.Header.Set("User-Agent", userAgent)
	if chiave != "" {
		req.Header.Set("Auth-Key", chiave)
	}
	corpo, _, err := enrich.Leggi(clientHTTP(), req, maxSSLBL)
	if err != nil {
		return nil, fmt.Errorf("SSLBL non scaricata: %s", enrich.Tronca(err.Error(), 200))
	}
	m, err := leggiSSLBL(bytes.NewReader(corpo))
	if err != nil {
		return nil, err
	}
	sslbl, sslblLetto = m, adessoSSL()
	return m, nil
}

// leggiSSLBL legge il CSV "Listingdate,SHA1,Listingreason" (le righe con #
// sono commenti).
func leggiSSLBL(r io.Reader) (map[string]string, error) {
	m := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 4096)
	for sc.Scan() {
		riga := strings.TrimSpace(sc.Text())
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		campi := strings.SplitN(riga, ",", 3)
		if len(campi) < 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(campi[1]))
		if len(h) != 40 {
			continue
		}
		if _, err := hex.DecodeString(h); err != nil {
			continue
		}
		motivo := ""
		if len(campi) == 3 {
			motivo = tronca(strings.TrimSpace(campi[2]), 120)
		}
		m[h] = motivo
		if len(m) > 500000 {
			return nil, errors.New("SSLBL oltre 500000 voci")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("SSLBL non leggibile")
	}
	if len(m) == 0 {
		return nil, errors.New("SSLBL vuota o in un formato inatteso")
	}
	return m, nil
}
