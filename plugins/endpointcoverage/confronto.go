package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Confronta valuta ogni host contro le fonti lette.
func Confronta(voci []*Voce, elenchi []Elenco, o opzioni) *Esito {
	es := &Esito{Conteggi: map[string]int{}, Orfani: map[string]int{}}
	indici := map[string]*indice{}
	for _, e := range elenchi {
		indici[e.Fonte] = indicizza(e.Dispositivi)
	}
	ora := adesso()
	sogliaEDR := ora.AddDate(0, 0, -o.giorniEDR)
	sogliaMDM := ora.AddDate(0, 0, -o.giorniMDM)

	for _, v := range voci {
		var fs []plugincontract.Finding
		nuovo := func(key string, sev plugincontract.Severity, titolo, dettagli string, ev map[string]any) {
			ev["names"], ev["ips"], ev["sources"] = v.Nomi, v.IP, v.Fonti
			f := plugincontract.Finding{Asset: v.Host, Kind: kind, Key: key, Severity: sev, Title: titolo, Detail: dettagli, Evidence: ev}
			if f.Normalize() {
				fs = append(fs, f)
			}
		}
		riga := map[string]any{"host": v.Host}
		uscita := map[string]any{"host": v.Host, "names": v.Nomi, "ips": v.IP, "sources": v.Fonti}
		if v.OS != "" {
			uscita["os"] = v.OS
		}
		scoperto, incerto := false, ""

		if ix := indici[fonteDefender]; ix != nil {
			m := ix.cerca(v, o.cfg.SoloIPScoperti)
			stato, nota := "", ""
			switch d := m.Dispositivo; {
			case m.Incerto != "":
				stato, incerto = "uncertain", m.Incerto
			case d == nil:
				stato = "missing"
				nuovo("edr/missing", plugincontract.SeverityMedium, "Host senza Defender for Endpoint",
					"Nessun dispositivo di Defender for Endpoint corrisponde all'host (per nome o IP): la macchina non ha un EDR che la sorvegli. Installare e attivare il sensore, o escludere l'host (exclude) se e' un dispositivo che non puo' averlo.",
					map[string]any{"provider": fonteDefender})
			case d.Onboarding != "" && d.Onboarding != "Onboarded":
				stato, nota = "missing", "visto da Defender ma non onboarded ("+d.Onboarding+")"
				nuovo("edr/missing", plugincontract.SeverityMedium, "Host senza Defender for Endpoint",
					"Defender conosce l'host solo dalla device discovery ("+d.Onboarding+"): il sensore non e' installato. Fare l'onboarding della macchina.",
					map[string]any{"provider": fonteDefender, "onboarding_status": d.Onboarding, "device_id": d.ID, "match": m.Base})
			case !d.Visto.IsZero() && d.Visto.Before(sogliaEDR) || d.Salute == "Inactive":
				stato, nota = "stale", "ultimo contatto "+data(d.Visto)
				nuovo("edr/stale", plugincontract.SeverityMedium, "Defender non riferisce da piu' di "+fmt.Sprint(o.giorniEDR)+" giorni",
					"Il dispositivo di Defender associato all'host non comunica da oltre la soglia: il sensore e' fermo, disinstallato o la macchina e' stata reinstallata senza onboarding. L'host e' scoperto.",
					map[string]any{"provider": fonteDefender, "last_seen": data(d.Visto), "health_status": d.Salute, "device_id": d.ID, "match": m.Base})
			case saluteCompromessa[d.Salute]:
				stato, nota = "impaired", d.Salute
				nuovo("edr/impaired", plugincontract.SeverityMedium, "Sensore Defender compromesso",
					"Defender riporta lo stato "+d.Salute+": il sensore non invia dati o comunica in modo parziale. Verificare il servizio Sense e la connettivita' verso il cloud di Defender.",
					map[string]any{"provider": fonteDefender, "health_status": d.Salute, "device_id": d.ID, "match": m.Base})
			default:
				stato = "covered"
			}
			if d := m.Dispositivo; d != nil && stato != "missing" {
				switch d.AV {
				case "Disabled":
					scoperto = true
					nota = strings.TrimSpace(nota + " antivirus disattivato")
					nuovo("edr/av-disabled", plugincontract.SeverityHigh, "Antivirus Defender disattivato",
						"Defender for Endpoint riporta l'antivirus disattivato sull'host: il sensore registra ma nulla blocca il malware. Riattivarlo o verificare che un altro antivirus sia attivo e registrato.",
						map[string]any{"provider": fonteDefender, "av_status": d.AV, "device_id": d.ID, "match": m.Base})
				case "NotUpdated":
					nuovo("edr/outdated", plugincontract.SeverityLow, "Firme dell'antivirus Defender non aggiornate",
						"Defender for Endpoint riporta le firme o il motore antivirus non aggiornati sull'host. Verificare gli aggiornamenti delle definizioni.",
						map[string]any{"provider": fonteDefender, "av_status": d.AV, "device_id": d.ID, "match": m.Base})
				}
				uscita["edr"] = map[string]any{"provider": fonteDefender, "device_id": d.ID, "name": d.Nome, "last_seen": data(d.Visto), "health_status": d.Salute,
					"onboarding_status": d.Onboarding, "av_status": d.AV, "agent_version": d.Agente, "os": d.OS, "match": m.Base, "duplicates": m.Duplicati}
			}
			if stato == "missing" || stato == "stale" || stato == "impaired" {
				scoperto = true
			}
			uscita["edr_status"] = stato
			riga["edr"] = stato
			if m.Base != "" {
				riga["match"] = m.Base
			}
			if nota != "" {
				riga["note"] = nota
			}
			es.Conteggi["edr_"+stato]++
		}

		if ix := indici[fonteIntune]; ix != nil {
			m := ix.cerca(v, o.cfg.SoloIPScoperti)
			stato := ""
			switch d := m.Dispositivo; {
			case m.Incerto != "":
				stato = "uncertain"
				if incerto == "" {
					incerto = m.Incerto
				}
			case d == nil:
				stato = "missing"
				if o.cfg.RichiediMDM {
					nuovo("mdm/missing", plugincontract.SeverityLow, "Host non gestito da Intune",
						"Nessun dispositivo di Intune corrisponde all'host: non riceve le policy di configurazione e conformita'. Registrarlo in Intune o escluderlo (exclude).",
						map[string]any{"provider": fonteIntune})
				}
			case d.Conformita == "noncompliant" || d.Conformita == "conflict" || d.Conformita == "error":
				stato = d.Conformita
				nuovo("mdm/noncompliant", plugincontract.SeverityMedium, "Dispositivo non conforme in Intune",
					"Intune riporta lo stato di conformita' "+d.Conformita+": il dispositivo non rispetta almeno una policy (cifratura, versione del sistema, antivirus). Il dettaglio e' nella console di Intune.",
					map[string]any{"provider": fonteIntune, "compliance_state": d.Conformita, "device_id": d.ID, "match": m.Base})
			case !d.Visto.IsZero() && d.Visto.Before(sogliaMDM):
				stato = "stale"
				nuovo("mdm/stale", plugincontract.SeverityLow, "Intune non sincronizza da piu' di "+fmt.Sprint(o.giorniMDM)+" giorni",
					"Il dispositivo non si sincronizza con Intune da oltre la soglia: le policy e lo stato di conformita' non sono aggiornati.",
					map[string]any{"provider": fonteIntune, "last_sync": data(d.Visto), "device_id": d.ID, "match": m.Base})
			default:
				stato = d.Conformita
				if stato == "" {
					stato = "managed"
				}
			}
			if d := m.Dispositivo; d != nil {
				uscita["mdm"] = map[string]any{"provider": fonteIntune, "device_id": d.ID, "name": d.Nome, "last_sync": data(d.Visto), "compliance_state": d.Conformita, "os": d.OS, "match": m.Base}
			}
			uscita["mdm_status"] = stato
			riga["mdm"] = stato
			es.Conteggi["mdm_"+stato]++
		}

		es.Righe = append(es.Righe, riga)
		switch {
		case incerto != "" && !scoperto:
			uscita["reason"] = incerto
			es.Incerti = append(es.Incerti, uscita)
			if riga["note"] == nil {
				riga["note"] = incerto
			}
		case scoperto:
			es.Scoperti = append(es.Scoperti, uscita)
		default:
			es.Coperti = append(es.Coperti, uscita)
		}
		es.Findings = append(es.Findings, fs...)
	}
	for _, e := range elenchi {
		ix := indici[e.Fonte]
		for _, d := range e.Dispositivi {
			if !ix.usati[d] {
				es.Orfani[e.Fonte]++
			}
		}
	}
	if es.Scoperti == nil {
		es.Scoperti = []any{}
	}
	if es.Coperti == nil {
		es.Coperti = []any{}
	}
	if es.Incerti == nil {
		es.Incerti = []any{}
	}
	return es
}
