package main

import (
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

// valutaFirme verifica le firme di un RRset. Ritorna il problema, la gravita'
// (info = nessun problema) e la scadenza della firma valida.
func (a *audit) valutaFirme(rrset []dns.RR, firme []*dns.RRSIG, chiavi []*dns.DNSKEY) (string, plugincontract.Severity, time.Time) {
	if len(rrset) == 0 {
		return "RRset assente", plugincontract.SeverityHigh, time.Time{}
	}
	if len(firme) == 0 {
		return "nessuna firma RRSIG", plugincontract.SeverityHigh, time.Time{}
	}
	ultimo := "nessuna firma verifica con le DNSKEY della zona"
	nonVerificabile := false
	for _, s := range firme {
		for _, k := range chiavi {
			if k.KeyTag() != s.KeyTag || k.Algorithm != s.Algorithm {
				continue
			}
			err := s.Verify(k, rrset)
			if errors.Is(err, dns.ErrAlg) {
				nonVerificabile = true
				continue
			}
			if err != nil {
				continue
			}
			inizio, fine := tempoRRSIG(s.Inception, a.ora), tempoRRSIG(s.Expiration, a.ora)
			switch {
			case a.ora.After(fine):
				ultimo = "firma scaduta il " + fine.UTC().Format(time.RFC3339)
				continue
			case a.ora.Before(inizio):
				ultimo = "firma valida solo dal " + inizio.UTC().Format(time.RFC3339)
				continue
			case fine.Sub(a.ora) < a.opz.avviso:
				return "firma in scadenza il " + fine.UTC().Format(time.RFC3339), plugincontract.SeverityMedium, fine
			}
			return "", plugincontract.SeverityInfo, fine
		}
	}
	if nonVerificabile && strings.HasPrefix(ultimo, "nessuna") {
		// Algoritmo che la libreria non sa verificare: nessun giudizio.
		return "", plugincontract.SeverityInfo, time.Time{}
	}
	return ultimo, plugincontract.SeverityHigh, time.Time{}
}

// tempoRRSIG interpreta un tempo di RRSIG (secondi a 32 bit in aritmetica
// seriale, RFC 4034 3.1.5) come il piu' vicino a ora.
func tempoRRSIG(v uint32, ora time.Time) time.Time {
	t := int64(v)
	adesso := ora.Unix()
	for t < adesso-(1<<31) {
		t += 1 << 32
	}
	return time.Unix(t, 0)
}

// separa divide la sezione answer nell'RRset del tipo voluto e nelle firme
// RRSIG che lo coprono.
func separa(answer []dns.RR, nome string, tipo uint16) ([]dns.RR, []*dns.RRSIG) {
	var rr []dns.RR
	var firme []*dns.RRSIG
	for _, r := range answer {
		if !strings.EqualFold(r.Header().Name, nome) {
			continue
		}
		if s, ok := r.(*dns.RRSIG); ok && s.TypeCovered == tipo {
			firme = append(firme, s)
			continue
		}
		if r.Header().Rrtype == tipo {
			rr = append(rr, r)
		}
	}
	return rr, firme
}

// chiaviDaDS ritorna le DNSKEY che hanno un DS corrispondente.
func chiaviDaDS(ds []*dns.DS, chiavi []*dns.DNSKEY) []*dns.DNSKEY {
	var out []*dns.DNSKEY
	for _, k := range chiavi {
		for _, d := range ds {
			if d.KeyTag != k.KeyTag() || d.Algorithm != k.Algorithm {
				continue
			}
			if calc := k.ToDS(d.DigestType); calc != nil && strings.EqualFold(calc.Digest, d.Digest) {
				out = append(out, k)
				break
			}
		}
	}
	return out
}

func descriviDS(ds []*dns.DS) []map[string]any {
	out := make([]map[string]any, 0, len(ds))
	for _, d := range ds {
		out = append(out, map[string]any{"key_tag": d.KeyTag, "algorithm": dns.AlgorithmToString[d.Algorithm], "digest_type": d.DigestType})
	}
	return out
}

func descriviChiavi(k []*dns.DNSKEY) []map[string]any {
	out := make([]map[string]any, 0, len(k))
	for _, c := range k {
		out = append(out, map[string]any{"key_tag": c.KeyTag(), "algorithm": dns.AlgorithmToString[c.Algorithm], "flags": c.Flags})
	}
	return out
}
