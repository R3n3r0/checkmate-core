package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// audit e' una verifica in corso.
type audit struct {
	dominio string
	opz     opzioni
	// res interroga il resolver (query ricorsive), ns i nameserver
	// autoritativi.
	res, ns trasporto
	ora     time.Time
}

// nameserver e' un nameserver autoritativo della zona.
type nameserver struct {
	Nome      string   `json:"name"`
	Indirizzi []string `json:"addresses"`
	// Stato: authoritative, lame, unreachable, unresolved.
	Stato  string `json:"status"`
	Motivo string `json:"reason,omitempty"`
	// buono e' l'ip:porta che ha risposto con autorita'.
	buono string
	// risponde: almeno un indirizzo ha risposto, anche senza autorita'.
	risponde bool
}

// raccolta accumula righe, finding ed errori.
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
	if !f.Normalize() {
		return
	}
	r.righe = append(r.righe, map[string]any{"check": f.Key, "ok": false, "severity": string(f.Severity), "detail": f.Title})
	r.findings = append(r.findings, f)
}

// fallito registra un controllo non riuscito per un errore: il quadro e'
// incompleto e l'uscita findings non emette.
func (r *raccolta) fallito(check string, err error) {
	r.righe = append(r.righe, map[string]any{"check": check, "ok": false, "severity": "", "detail": "non verificato — " + pulisci(err)})
	r.errori = append(r.errori, check+": "+pulisci(err))
	r.incompleto = true
}

func (a *audit) nuovo(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif ...string) plugincontract.Finding {
	return plugincontract.Finding{
		Asset: a.dominio, Kind: kindDNSAudit, Key: chiave, Severity: sev,
		Title: titolo, Detail: dettaglio, Evidence: ev, References: rif,
	}
}

// errRcode e' una risposta del resolver con un rcode d'errore (SERVFAIL,
// REFUSED...): non dice nulla sul dominio.
type errRcode struct{ rcode int }

func (e errRcode) Error() string { return "il resolver ha risposto " + dns.RcodeToString[e.rcode] }

// ricorsiva manda una query al resolver. NXDOMAIN e risposta vuota sono un
// risultato (nessun record); gli altri rcode sono errori.
func (a *audit) ricorsiva(ctx context.Context, nome string, tipo uint16, do bool) ([]dns.RR, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(nome), tipo)
	q.RecursionDesired = true
	q.SetEdns0(dimensioneEDNS, do)
	r, err := a.res.Interroga(ctx, q, a.opz.resolver)
	if err != nil {
		return nil, err
	}
	switch r.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return r.Answer, nil
	}
	return nil, errRcode{r.Rcode}
}

// autoritativa manda una query senza ricorsione a un nameserver.
func (a *audit) autoritativa(ctx context.Context, server, nome string, tipo uint16, do bool) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(nome), tipo)
	q.RecursionDesired = false
	q.SetEdns0(dimensioneEDNS, do)
	return a.ns.Interroga(ctx, q, server)
}

// pulisci riporta il motivo di un blocco di netguard senza cio' che lo precede.
func pulisci(err error) string {
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	return tronca(s, 200)
}
