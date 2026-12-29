package main

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// raccolta accumula righe, finding ed errori dei lookup.
type raccolta struct {
	righe      []map[string]any
	findings   []plugincontract.Finding
	errori     []string
	incompleto bool
}

func (r *raccolta) ok(check, dettaglio string) {
	r.righe = append(r.righe, map[string]any{"check": check, "ok": true, "severity": "", "detail": dettaglio})
}

func (r *raccolta) problema(f plugincontract.Finding) {
	r.righe = append(r.righe, map[string]any{"check": f.Key, "ok": false, "severity": string(f.Severity), "detail": f.Title})
	r.findings = append(r.findings, f)
}

// fallito registra un lookup non riuscito per un errore del DNS: il controllo
// non si valuta e il quadro e' incompleto.
func (r *raccolta) fallito(check string, err error) {
	msg := fmt.Sprintf("%s: %s", check, pulisci(err))
	r.righe = append(r.righe, map[string]any{"check": check, "ok": false, "severity": "", "detail": "non verificato — " + pulisci(err)})
	r.errori = append(r.errori, msg)
	r.incompleto = true
}

// nonTrovato distingue "il record non c'e'" (NXDOMAIN o risposta vuota), che
// e' un risultato, da un errore del DNS, che non lo e'.
func nonTrovato(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func pulisci(err error) string {
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	return tronca(s, 200)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func troncaTutti(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = tronca(s, maxValore)
	}
	return out
}
