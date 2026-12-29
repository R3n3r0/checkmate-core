package main

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Valuta compone righe e finding. dom nil vuol dire "non trovato".
func Valuta(asset string, dom *Dominio, avviso int, ora time.Time, res map[string]any) ([]map[string]any, []plugincontract.Finding) {
	righe := []map[string]any{}
	findings := []plugincontract.Finding{}
	riga := func(check, valore string, sev plugincontract.Severity, dettaglio string) {
		righe = append(righe, map[string]any{"check": check, "value": valore, "severity": string(sev), "detail": dettaglio})
	}
	nuovo := func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) {
		f := plugincontract.Finding{
			Asset: asset, Kind: kindDominio, Key: chiave, Severity: sev, Title: titolo, Detail: dettaglio, Evidence: ev,
			References: []string{"https://lookup.icann.org/"},
		}
		if f.Normalize() {
			findings = append(findings, f)
		}
		riga(chiave, "", sev, titolo)
	}

	if dom == nil {
		res["found"] = false
		nuovo("expiry", plugincontract.SeverityHigh, "Dominio "+asset+" non trovato nel registro",
			"Il registro risponde che il dominio non esiste: non e' registrato, e' scaduto ed e' stato cancellato, o il nome e' sbagliato. Un dominio in uso che risulta libero puo' essere registrato da chiunque.",
			map[string]any{"found": false})
		res["findings"] = len(findings)
		return righe, findings
	}
	res["found"] = true

	nomeReg, ianaID, _ := registrar(dom.Entities, 0)
	res["registrar"] = nomeReg
	if ianaID != "" {
		res["registrar_iana_id"] = ianaID
	}
	riga("registrar", nomeReg, "", "")

	creato, okC := dom.data("registration")
	scade, okS := dom.data("expiration")
	agg, okA := dom.data("last changed")
	if okC {
		res["created"] = creato.Format(time.RFC3339)
		riga("registration", creato.Format("2006-01-02"), "", "")
	}
	if okA {
		res["updated"] = agg.Format(time.RFC3339)
	}

	var stati, epp []string
	set := map[string]bool{}
	for i, s := range dom.Status {
		if i >= maxStati {
			break
		}
		s = tronca(strings.TrimSpace(s), 60)
		stati = append(stati, s)
		epp = append(epp, statoEPP(s))
		set[compatto(s)] = true
	}
	sort.Strings(epp)
	if stati == nil {
		stati, epp = []string{}, []string{}
	}
	res["status"] = stati
	res["status_epp"] = epp
	riga("status", strings.Join(epp, ", "), "", "")

	var ns []string
	for i, n := range dom.Nameservers {
		if i >= maxNS {
			break
		}
		if v := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n.LDHName), ".")); v != "" {
			ns = append(ns, tronca(v, 253))
		}
	}
	sort.Strings(ns)
	if ns == nil {
		ns = []string{}
	}
	res["nameservers"] = ns
	riga("nameservers", strings.Join(ns, ", "), "", "")

	// Scadenza: sempre un finding.
	evScad := map[string]any{"registrar": nomeReg}
	if okC {
		evScad["created"] = creato.Format("2006-01-02")
	}
	inCancellazione := set["pendingdelete"] || set["redemptionperiod"]
	switch {
	case inCancellazione:
		evScad["status"] = epp
		nuovo("expiry", plugincontract.SeverityHigh, "Dominio "+asset+" in cancellazione",
			"Il registro riporta pendingDelete o redemptionPeriod: il dominio e' scaduto e sta per tornare libero. Rinnovarlo o riscattarlo subito presso il registrar.", evScad)
	case !okS:
		nuovo("expiry", plugincontract.SeverityInfo, "Scadenza di "+asset+" non pubblicata dal registro",
			"Il registro non riporta la data di scadenza via RDAP (alcuni ccTLD non la pubblicano): va verificata presso il registrar.", evScad)
	default:
		giorni := int(scade.Sub(ora).Hours() / 24)
		res["expires"] = scade.Format(time.RFC3339)
		res["days_to_expiry"] = giorni
		evScad["expires"] = scade.Format("2006-01-02")
		data := scade.Format("2006-01-02")
		switch {
		case !scade.After(ora):
			nuovo("expiry", plugincontract.SeverityHigh, "Dominio "+asset+" scaduto il "+data,
				"La data di scadenza e' passata: il dominio puo' smettere di risolvere ed essere cancellato. Rinnovarlo subito.", evScad)
		case giorni < avviso:
			nuovo("expiry", plugincontract.SeverityMedium, "Dominio "+asset+" in scadenza il "+data,
				fmt.Sprintf("Mancano meno di %d giorni alla scadenza. Rinnovare il dominio o verificare che il rinnovo automatico sia attivo.", avviso), evScad)
		default:
			nuovo("expiry", plugincontract.SeverityInfo, "Dominio "+asset+" in scadenza il "+data,
				"Scadenza registrata. Il finding resta aperto e cambia a ogni rinnovo.", evScad)
		}
	}

	// DNSSEC.
	switch {
	case dom.SecureDNS == nil || dom.SecureDNS.DelegationSigned == nil:
		res["dnssec"] = nil
		nuovo("dnssec", plugincontract.SeverityInfo, "DNSSEC di "+asset+" non dichiarato dal registro",
			"La risposta RDAP non riporta secureDNS.delegationSigned: lo stato di DNSSEC non e' noto.", nil)
	case !*dom.SecureDNS.DelegationSigned:
		res["dnssec"] = false
		nuovo("dnssec", plugincontract.SeverityLow, "DNSSEC non attivo per "+asset,
			"Senza DNSSEC le risposte DNS del dominio possono essere falsificate (cache poisoning). Firmare la zona e pubblicare il record DS presso il registrar.",
			map[string]any{"delegation_signed": false})
	default:
		res["dnssec"] = true
		riga("dnssec", "firmato", "", "delegationSigned")
	}

	// Blocco dei trasferimenti.
	if set["clienttransferprohibited"] || set["servertransferprohibited"] {
		riga("transfer-lock", "attivo", "", "")
	} else {
		dettaglio := "Senza clientTransferProhibited il dominio puo' essere trasferito a un altro registrar con il solo codice di autorizzazione. Chiedere al registrar di attivare il blocco."
		if len(stati) == 0 {
			dettaglio += " Il registro non pubblica gli stati: il blocco potrebbe esserci comunque."
		}
		nuovo("transfer-lock", plugincontract.SeverityLow, "Blocco dei trasferimenti assente per "+asset, dettaglio,
			map[string]any{"status": epp})
	}
	res["findings"] = len(findings)
	return righe, findings
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
