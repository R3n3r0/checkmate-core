package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// accumulo raccoglie un finding e gli indirizzi su cui vale.
type accumulo struct {
	f         plugincontract.Finding
	indirizzi []string
}

func (e *esame) findings() []plugincontract.Finding {
	ordine := []string{}
	acc := map[string]*accumulo{}
	aggiungi := func(f plugincontract.Finding, ip string) {
		k := f.Kind + "\x00" + f.Key
		a, ok := acc[k]
		if !ok {
			a = &accumulo{f: f}
			acc[k] = a
			ordine = append(ordine, k)
		} else if plugincontract.Severity(f.Severity).Rank() > a.f.Severity.Rank() {
			a.f.Severity = f.Severity
		}
		if !contiene(a.indirizzi, ip) {
			a.indirizzi = append(a.indirizzi, ip)
		}
	}

	for _, ep := range e.porte {
		for _, ei := range ep.Indirizzi {
			for _, v := range e.o.Versioni {
				nv := nomiVersione[v]
				ev := ei.Versioni[nv]
				if ev == nil || !ev.Accettata {
					continue
				}
				if v <= verTLS11 && (ep.Servizio != servTLS || v == verSSL3) {
					sev := plugincontract.SeverityMedium
					if v == verSSL3 {
						sev = plugincontract.SeverityHigh
					}
					aggiungi(plugincontract.Finding{
						Asset: e.host, Kind: kindProtocollo, Key: fmt.Sprintf("%s/%d/%s", ep.Servizio, ep.Porta, nv), Severity: sev,
						Title:  fmt.Sprintf("%s accetta %s su %d", strings.ToUpper(ep.Servizio), titoloVersione(nv), ep.Porta),
						Detail: dettaglioVersione(v, ep.Servizio),
						Port:   ep.Porta, Protocol: "tcp",
						Evidence:   map[string]any{"service": ep.Servizio, "version": nv, "starttls": conStartTLS(ep.Servizio)},
						References: []string{"https://www.rfc-editor.org/rfc/rfc8996", "https://www.rfc-editor.org/rfc/rfc7568"},
					}, ei.IP)
				}
				for i, id := range ev.ids {
					nome := nomeSuite(id)
					d := ValutaSuite(nome)
					if d.Gravita == "" {
						continue
					}
					ev2 := map[string]any{"suite": nome, "id": fmt.Sprintf("0x%04X", id), "version": nv, "service": ep.Servizio, "weakness": d.Motivo, "preference": i + 1}
					if ev.OrdineServer != nil {
						ev2["server_order"] = *ev.OrdineServer
					}
					aggiungi(plugincontract.Finding{
						Asset: e.host, Kind: kindCipher, Key: fmt.Sprintf("%d/%s/%s", ep.Porta, nv, nome), Severity: plugincontract.Severity(d.Gravita),
						Title:  fmt.Sprintf("Suite TLS debole accettata su %d (%s): %s", ep.Porta, titoloVersione(nv), nome),
						Detail: dettaglioSuite(d.Motivo),
						Port:   ep.Porta, Protocol: "tcp", Evidence: ev2,
						References: []string{"https://ssl-config.mozilla.org/", "https://ciphersuite.info/cs/" + nome + "/"},
					}, ei.IP)
				}
			}
			if r := ei.Revoca; r != nil {
				ev := map[string]any{"serial": r.Seriale, "issuer": r.Emittente, "method": r.Metodo, "source": r.Fonte, "ocsp_in_aia": r.OCSPinAIA, "ocsp_stapled": r.Pinzata}
				switch r.Stato {
				case revocaRevocato:
					ev["revoked_at"], ev["reason"] = r.RevocatoIl.UTC().Format(time.RFC3339), r.Motivo
					aggiungi(plugincontract.Finding{
						Asset: e.host, Kind: kindRevoca, Key: fmt.Sprintf("%d/revoked", ep.Porta), Severity: plugincontract.SeverityHigh,
						Title:  fmt.Sprintf("Certificato revocato su %d", ep.Porta),
						Detail: "La CA ha revocato il certificato servito: i browser e i client che controllano la revoca rifiutano la connessione, e la revoca indica spesso una chiave compromessa. Sostituire subito il certificato e la chiave.",
						Port:   ep.Porta, Protocol: "tcp", Evidence: ev,
						References: []string{"https://www.rfc-editor.org/rfc/rfc5280#section-5"},
					}, ei.IP)
				case revocaNessunaInfo:
					aggiungi(plugincontract.Finding{
						Asset: e.host, Kind: kindRevoca, Key: fmt.Sprintf("%d/no-revocation-info", ep.Porta), Severity: plugincontract.SeverityLow,
						Title:  fmt.Sprintf("Certificato senza informazioni di revoca su %d", ep.Porta),
						Detail: "Il certificato non indica ne' una CRL ne' un responder OCSP: se la chiave venisse compromessa, nessun client potrebbe saperlo. Succede con i certificati di CA interne o autofirmati: configurare la CA perche' pubblichi una CRL.",
						Port:   ep.Porta, Protocol: "tcp", Evidence: ev,
						References: []string{"https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13"},
					}, ei.IP)
				}
				if r.OCSPinAIA && !r.Pinzata && r.Stato != revocaRevocato {
					aggiungi(plugincontract.Finding{
						Asset: e.host, Kind: kindRevoca, Key: fmt.Sprintf("%d/ocsp-stapling", ep.Porta), Severity: plugincontract.SeverityInfo,
						Title:  fmt.Sprintf("OCSP stapling non attivo su %d", ep.Porta),
						Detail: "Il certificato indica un responder OCSP ma il server non allega la risposta OCSP all'handshake: ogni client deve chiederla alla CA, che vede cosi' chi visita il sito. Attivare l'OCSP stapling sul server.",
						Port:   ep.Porta, Protocol: "tcp", Evidence: ev,
						References: []string{"https://www.rfc-editor.org/rfc/rfc6066#section-8"},
					}, ei.IP)
				}
			}
			if strings.HasPrefix(ei.SSLBL, "listed") {
				key := "sslbl/certificate"
				if ep.Porta != portaDefault {
					key += ":" + strconv.Itoa(ep.Porta)
				}
				aggiungi(plugincontract.Finding{
					Asset: e.host, Kind: kindIntel, Key: key, Severity: plugincontract.SeverityHigh,
					Title:  "Certificato nella SSL Blacklist di abuse.ch",
					Detail: "Lo SHA-1 del certificato servito e' nell'elenco SSLBL dei certificati usati da server di comando e controllo di malware (" + strings.TrimPrefix(ei.SSLBL, "listed: ") + "). Se il servizio e' dell'organizzazione e' probabilmente compromesso: isolarlo e indagare.",
					Port:   ep.Porta, Protocol: "tcp",
					Evidence:   map[string]any{"sha1": ei.SHA1, "reason": strings.TrimPrefix(ei.SSLBL, "listed: ")},
					References: []string{"https://sslbl.abuse.ch/"},
				}, ei.IP)
			}
		}
	}

	out := []plugincontract.Finding{}
	perKind := map[string]int{}
	for _, k := range ordine {
		a := acc[k]
		if perKind[a.f.Kind] >= maxFindingPerKind {
			continue
		}
		sort.Strings(a.indirizzi)
		ev := map[string]any{}
		for kk, vv := range a.f.Evidence {
			ev[kk] = vv
		}
		ev["addresses"] = a.indirizzi
		a.f.Evidence = ev
		if a.f.Normalize() {
			perKind[a.f.Kind]++
			out = append(out, a.f)
		}
	}
	return out
}
