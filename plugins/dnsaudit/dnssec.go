package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

// verificaDNSSEC confronta il DS presso il padre con le DNSKEY della zona e
// verifica le firme del DNSKEY e del SOA.
func (a *audit) verificaDNSSEC(ctx context.Context, n *nameserver, res map[string]any, racc *raccolta) {
	rif := "https://www.rfc-editor.org/rfc/rfc4035"
	zona := dns.Fqdn(a.dominio)
	dsRR, err := a.ricorsiva(ctx, a.dominio, dns.TypeDS, true)
	if err != nil {
		racc.fallito("dnssec", err)
		return
	}
	var ds []*dns.DS
	for _, rr := range dsRR {
		if d, ok := rr.(*dns.DS); ok && strings.EqualFold(d.Hdr.Name, zona) {
			ds = append(ds, d)
		}
	}
	rk, err := a.autoritativa(ctx, n.buono, a.dominio, dns.TypeDNSKEY, true)
	if err != nil {
		racc.fallito("dnssec", err)
		return
	}
	rrChiavi, firmeChiavi := separa(rk.Answer, zona, dns.TypeDNSKEY)
	var dnskey []*dns.DNSKEY
	for _, rr := range rrChiavi {
		dnskey = append(dnskey, rr.(*dns.DNSKEY))
	}
	info := map[string]any{"ds": len(ds), "dnskey": len(dnskey)}
	res["dnssec"] = info

	switch {
	case len(ds) == 0 && len(dnskey) == 0:
		info["enabled"] = false
		racc.problema(a.nuovo("dnssec", plugincontract.SeverityLow, "DNSSEC non attivo",
			"La zona non e' firmata e il padre non pubblica un DS: le risposte del dominio non sono autenticate e un resolver puo' essere ingannato con risposte false (cache poisoning). Firmare la zona e pubblicare il DS presso il registrar.",
			nil, rif))
		return
	case len(dnskey) == 0:
		info["enabled"] = true
		racc.problema(a.nuovo("dnssec-ds", plugincontract.SeverityHigh, "DS presso il padre ma nessuna DNSKEY nella zona",
			"Il padre dichiara che la zona e' firmata, ma i nameserver non pubblicano DNSKEY: per i resolver che validano la zona e' bogus e il dominio non risolve. Ripubblicare le chiavi o togliere il DS presso il registrar.",
			map[string]any{"ds": descriviDS(ds)}, rif))
		return
	}
	info["enabled"] = true
	racc.ok("dnssec", fmt.Sprintf("%d DNSKEY, %d DS", len(dnskey), len(ds)))

	if len(ds) == 0 {
		racc.problema(a.nuovo("dnssec-ds", plugincontract.SeverityLow, "Zona firmata ma DS assente presso il padre",
			"La zona ha le DNSKEY ma il padre non pubblica il DS: la catena di fiducia non arriva alla zona e nessun resolver ne valida le firme. Pubblicare il DS presso il registrar.",
			map[string]any{"dnskey": descriviChiavi(dnskey)}, rif))
	} else if ksk := chiaviDaDS(ds, dnskey); len(ksk) == 0 {
		racc.problema(a.nuovo("dnssec-ds", plugincontract.SeverityHigh, "Il DS presso il padre non corrisponde a nessuna DNSKEY",
			"Nessuna DNSKEY della zona ha il digest pubblicato nel DS: per i resolver che validano la zona e' bogus e il dominio non risolve. Succede dopo un rollover della KSK senza aggiornare il DS: allineare il DS presso il registrar.",
			map[string]any{"ds": descriviDS(ds), "dnskey": descriviChiavi(dnskey)}, rif))
	} else {
		racc.ok("dnssec-ds", fmt.Sprintf("DS corrisponde alla chiave %d", ksk[0].KeyTag()))
	}

	rs, err := a.autoritativa(ctx, n.buono, a.dominio, dns.TypeSOA, true)
	if err != nil {
		racc.fallito("dnssec-signature", err)
		return
	}
	rrSOA, firmeSOA := separa(rs.Answer, zona, dns.TypeSOA)

	var problemi []map[string]any
	peggiore := plugincontract.SeverityInfo
	scadenza := time.Time{}
	for _, insieme := range []struct {
		nome  string
		rrset []dns.RR
		firme []*dns.RRSIG
	}{{"DNSKEY", rrChiavi, firmeChiavi}, {"SOA", rrSOA, firmeSOA}} {
		esito, sev, fine := a.valutaFirme(insieme.rrset, insieme.firme, dnskey)
		if sev != plugincontract.SeverityInfo {
			problemi = append(problemi, map[string]any{"rrset": insieme.nome, "problem": esito})
			if sev.Rank() > peggiore.Rank() {
				peggiore = sev
			}
		}
		if !fine.IsZero() && (scadenza.IsZero() || fine.Before(scadenza)) {
			scadenza = fine
		}
	}
	if !scadenza.IsZero() {
		info["signature_expires"] = scadenza.UTC().Format(time.RFC3339)
	}
	if len(problemi) == 0 {
		racc.ok("dnssec-signature", "firme valide fino al "+scadenza.UTC().Format("2006-01-02 15:04 MST"))
		return
	}
	ev := map[string]any{"problems": problemi}
	if !scadenza.IsZero() {
		ev["expires"] = scadenza.UTC().Format(time.RFC3339)
	}
	titolo := "Firme DNSSEC in scadenza"
	dettaglio := fmt.Sprintf("Le firme RRSIG della zona scadono fra meno di %d ore: se il processo di firma non le rinnova, la zona diventa bogus e il dominio smette di risolvere per i resolver che validano. Verificare la firma automatica della zona.", int(a.opz.avviso.Hours()))
	if peggiore == plugincontract.SeverityHigh {
		titolo = "Firme DNSSEC scadute, mancanti o non valide"
		dettaglio = "Le firme RRSIG del DNSKEY o del SOA sono scadute, non ancora valide, mancanti o non verificano con le chiavi della zona: per i resolver che validano la zona e' bogus e il dominio non risolve. Rifirmare la zona."
	}
	racc.problema(a.nuovo("dnssec-signature", peggiore, titolo, dettaglio, ev, rif))
}
