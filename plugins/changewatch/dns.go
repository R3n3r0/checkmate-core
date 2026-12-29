package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugins/netguard"
)

// maxRigheDNS sono i record riportati nell'evidenza di un oggetto dns.
const maxRigheDNS = 50

func preparaDNS(o *oggetto) error {
	nome := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(o.Bersaglio)), ".")
	if _, err := netip.ParseAddr(nome); err == nil || !nomeValido.MatchString(nome) || len(nome) > 253 {
		return fmt.Errorf("nome DNS non valido: %q", tronca(nome, 80))
	}
	scelti := map[string]bool{}
	for _, r := range o.Record {
		t := strings.ToUpper(strings.TrimSpace(r))
		if !contiene(tipiRecord, t) {
			return fmt.Errorf("records: %q non supportato (%s)", tronca(r, 20), strings.Join(tipiRecord, ", "))
		}
		scelti[t] = true
	}
	for _, t := range tipiRecord {
		if len(scelti) == 0 || scelti[t] {
			o.tipi = append(o.tipi, t)
		}
	}
	o.nome, o.asset = nome, nome
	o.descr = "i record " + strings.Join(o.tipi, ", ") + " di " + nome
	o.chiave = "dns/" + nome + "/" + strings.Join(o.tipi, ",")
	return nil
}

// osservaDNS interroga il resolver per ogni tipo e calcola l'impronta
// dell'insieme dei record, senza TTL e in ordine: l'ordine delle risposte e
// i TTL che scendono non sono un cambio.
func osservaDNS(ctx context.Context, o *oggetto, resolver string, esplicito bool, timeout time.Duration) osservazione {
	if resolver == "" {
		return osservazione{err: fmt.Errorf("nessun resolver di sistema in %s: indicane uno in configurazione", resolvConf)}
	}
	d := &net.Dialer{Timeout: timeout}
	if esplicito {
		d = netguard.Dialer(timeout).Net()
	}
	var righe []string
	for _, t := range o.tipi {
		tipo := dns.StringToType[t]
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(o.nome), tipo)
		q.RecursionDesired = true
		q.SetEdns0(4096, false)
		c := &dns.Client{Net: "udp", Dialer: d, UDPSize: 4096}
		r, _, err := c.ExchangeContext(ctx, q, resolver)
		if err == nil && r.Truncated {
			c.Net = "tcp"
			r, _, err = c.ExchangeContext(ctx, q, resolver)
		}
		if err != nil {
			return osservazione{err: fmt.Errorf("query %s: %w", t, err)}
		}
		if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
			return osservazione{err: fmt.Errorf("query %s: il resolver ha risposto %s", t, dns.RcodeToString[r.Rcode])}
		}
		for _, rr := range r.Answer {
			if rr.Header().Rrtype != tipo {
				continue
			}
			righe = append(righe, t+" "+rdata(rr))
		}
	}
	return osservazione{impronta: ImprontaDNS(o.tipi, righe), dettagli: descriviRecord(righe)}
}

// rdata e' la parte dati del record in forma canonica: nomi in minuscolo,
// TXT cosi' com'e'.
func rdata(rr dns.RR) string {
	s := strings.TrimPrefix(rr.String(), rr.Header().String())
	if rr.Header().Rrtype != dns.TypeTXT {
		s = strings.ToLower(s)
	}
	return strings.TrimSpace(s)
}

// ImprontaDNS e' lo SHA-256 dei tipi sorvegliati e delle righe "TIPO dati"
// ordinate e senza doppioni.
func ImprontaDNS(tipi, righe []string) string {
	r := append([]string(nil), righe...)
	sort.Strings(r)
	h := sha256.New()
	fmt.Fprintf(h, "types=%s\n", strings.Join(tipi, ","))
	prec := ""
	for i, x := range r {
		if i > 0 && x == prec {
			continue
		}
		prec = x
		h.Write([]byte(x))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func descriviRecord(righe []string) map[string]any {
	r := append([]string(nil), righe...)
	sort.Strings(r)
	troncato := len(r) > maxRigheDNS
	if troncato {
		r = r[:maxRigheDNS]
	}
	for i := range r {
		r[i] = tronca(r[i], 300)
	}
	out := map[string]any{"records": r, "count": len(righe)}
	if troncato {
		out["records_truncated"] = true
	}
	return out
}
