package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// Verifica esegue il controllo e ritorna sempre un esito, anche in caso di
// errore: un dominio irraggiungibile non e' un guasto del nodo, e' il
// risultato. Far fallire il nodo impedirebbe di reagire al problema nel flow.
func Verifica(ctx context.Context, cfg config, target, modo string) map[string]any {
	res := map[string]any{
		"target": target, "mode": modo, "reachable": false,
		"resolved": []string{}, "status": 0, "latency_ms": 0, "detail": "",
	}
	inizio := time.Now()

	host, schema, porta := scomponi(target, cfg.Porta)
	res["host"] = host

	ind, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		res["detail"] = "DNS: " + pulisci(err)
		res["latency_ms"] = time.Since(inizio).Milliseconds()
		return res
	}
	res["resolved"] = ind
	if modo == "dns" {
		res["reachable"] = true
		res["detail"] = fmt.Sprintf("risolto in %s", strings.Join(ind, ", "))
		res["latency_ms"] = time.Since(inizio).Milliseconds()
		return res
	}

	if modo == "tcp" {
		conn, err := netguard.Dialer(0).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
		res["latency_ms"] = time.Since(inizio).Milliseconds()
		res["port"] = porta
		if err != nil {
			res["detail"] = "TCP: " + pulisci(err)
			return res
		}
		_ = conn.Close()
		res["reachable"] = true
		res["detail"] = fmt.Sprintf("connesso a %s:%d", host, porta)
		return res
	}

	// modo http
	u := target
	if !strings.Contains(u, "://") {
		u = schema + "://" + u
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		res["detail"] = "URL non valida: " + pulisci(err)
		return res
	}
	tr := netguard.Transport()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: cfg.TLSNonVerificato}
	client := &http.Client{Transport: tr, CheckRedirect: netguard.LimitaRedirect}
	if cfg.NonSeguireRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
	res["latency_ms"] = time.Since(inizio).Milliseconds()
	if err != nil {
		res["detail"] = "HTTP: " + pulisci(err)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
	res["status"] = resp.StatusCode

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		res["tls_expires"] = cert.NotAfter.UTC().Format(time.RFC3339)
		res["tls_days_left"] = int(time.Until(cert.NotAfter).Hours() / 24)
	}

	if len(cfg.StatusAttesi) > 0 {
		for _, s := range cfg.StatusAttesi {
			if s == resp.StatusCode {
				res["reachable"] = true
				break
			}
		}
		if res["reachable"] != true {
			res["detail"] = fmt.Sprintf("status %d non fra quelli attesi", resp.StatusCode)
			return res
		}
	} else {
		// Nessuno status atteso: il server ha risposto, quindi e' raggiungibile.
		// Anche un 500 dice che il dominio c'e' ed e' servito.
		res["reachable"] = true
	}
	res["detail"] = resp.Status
	return res
}
