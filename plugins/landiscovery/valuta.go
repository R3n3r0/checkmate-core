package main

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

var rifLLMNR = []string{
	"https://attack.mitre.org/techniques/T1557/001/",
	"https://learn.microsoft.com/windows-server/networking/technologies/dns/llmnr",
}

// unisciPassivo porta gli emittenti dell'ascolto fra i dispositivi.
func (sc *Scoperta) unisciPassivo() {
	if sc.Passivo == nil {
		return
	}
	for ip, e := range sc.Passivo.Emittenti {
		d := sc.dispositivo(ip)
		if d.Query == nil {
			d.Query = map[string][]string{}
		}
		for proto, n := range e.Conteggi {
			if n > 0 {
				d.Protocolli[proto+"-query"] = true
				d.Query[proto] = e.Nomi[proto]
			}
		}
	}
}

// Completo dice se l'uscita findings si puo' emettere: ogni sonda ha avuto
// il suo socket e i suoi invii, l'ascolto chiesto e' andato fino in fondo, e
// almeno un dispositivo ha risposto. Il silenzio di tutti vuol dire di
// solito che lo scanner non e' sul segmento, o che un firewall lo isola:
// non che i servizi siano spariti.
func (sc *Scoperta) Completo(o opzioni) (bool, string) {
	for _, nome := range []string{"nbns", "mdns", "mdns-istanze", "ssdp", "wsd"} {
		if c := sc.Conteggi[nome]; c != nil && c.Errore != "" {
			return false, fmt.Sprintf("sonda %s: %s", nome, c.Errore)
		}
	}
	if o.passivo {
		if sc.Passivo == nil {
			return false, "ascolto passivo non eseguito"
		}
		if inc, motivo := sc.Passivo.incompleto(); inc {
			return false, motivo
		}
	}
	if len(sc.indice) == 0 {
		return false, "nessun dispositivo ha risposto: lo scanner e' sullo stesso segmento dei bersagli?"
	}
	return true, ""
}

// Valuta produce i finding lan-service.
func Valuta(sc *Scoperta) []plugincontract.Finding {
	sc.unisciPassivo()
	var fs []plugincontract.Finding
	for _, ip := range sc.indirizzi() {
		d := sc.indice[ip]
		add := func(chiave string, porta int, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif []string) {
			f := plugincontract.Finding{
				Asset: d.Asset, Kind: kind, Key: chiave, Severity: sev, Title: titolo, Detail: dettaglio,
				Port: porta, Protocol: "udp", Evidence: ev, References: rif,
			}
			if f.Normalize() {
				fs = append(fs, f)
			}
		}
		if d.Protocolli["nbns"] {
			ev := map[string]any{"netbios_name": d.NetBIOS, "workgroup": d.Gruppo, "roles": d.Ruoli}
			if d.MAC != "" {
				ev["mac"] = d.MAC
			}
			titolo := "NetBIOS name service attivo"
			if d.NetBIOS != "" {
				titolo += " (" + d.NetBIOS + ")"
			}
			add("nbns/enabled", portaNBNS, plugincontract.SeverityLow, titolo,
				"L'host risponde a NBSTAT su udp/137: NetBIOS over TCP/IP e' attivo e rivela nome, gruppo di lavoro, ruoli e MAC a chiunque nel segmento. Dove non serve (reti con solo DNS), disattivare NetBIOS over TCP/IP nelle proprieta' della scheda di rete o via DHCP (opzione 001 di Microsoft).",
				ev, []string{"https://www.rfc-editor.org/rfc/rfc1002"})
		}
		if d.Protocolli["mdns"] {
			ev := map[string]any{"service_types": d.TipiMDNS, "hostnames": d.NomiMDNS}
			add("mdns/unicast-response", portaMDNS, plugincontract.SeverityLow, "Il responder mDNS risponde a query unicast",
				"L'host risponde su udp/5353 a query mDNS mandate da un'altra rete o da una porta qualsiasi: annuncia servizi, nomi e versioni a chiunque lo raggiunga, e se e' esposto oltre il segmento puo' essere usato per amplificazione. Limitare mDNS al segmento locale (firewall su udp/5353 in ingresso da altre reti) o disattivarlo dove non serve.",
				ev, []string{"https://www.rfc-editor.org/rfc/rfc6762#section-5.5", "https://www.kb.cert.org/vuls/id/550620"})
		}
		if d.Protocolli["ssdp"] {
			server := ""
			for _, s := range d.SSDP {
				if s.Server != "" {
					server = s.Server
					break
				}
			}
			ev := map[string]any{"server": server, "search_targets": stSSDP(d)}
			titolo := "SSDP/UPnP risponde a M-SEARCH"
			if p, v := prodottoServer(server); p != "" {
				titolo += " (" + strings.TrimSpace(p+" "+v) + ")"
			}
			add("ssdp/exposed", portaSSDP, plugincontract.SeverityInfo, titolo,
				"Il dispositivo risponde a SSDP su udp/1900 e annuncia i suoi servizi UPnP. Normale in una LAN domestica o di ufficio; in una rete server o esposta va disattivato.",
				ev, []string{"https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf"})
		}
		if d.igd() {
			ev := map[string]any{"search_targets": stSSDP(d)}
			if d.UPnP != nil {
				ev["model"], ev["services"] = d.modello(), d.UPnP.Servizi
			}
			add("upnp/igd-exposed", portaSSDP, plugincontract.SeverityMedium, "Router UPnP Internet Gateway Device raggiungibile",
				"Il dispositivo annuncia il servizio IGD (WANIPConnection o WANPPPConnection): qualunque host della rete, compreso un malware, puo' aprire porte dall'esterno verso l'interno con AddPortMapping, senza autenticazione. Disattivare UPnP IGD sul router, o limitarlo agli host autorizzati. Il plugin non ha invocato alcuna azione del servizio.",
				ev, []string{"https://www.kb.cert.org/vuls/id/357851", "https://attack.mitre.org/techniques/T1599/"})
		}
		if d.Protocolli["wsd"] && d.WSD != nil {
			ev := map[string]any{"types": d.WSD.Tipi, "scopes": d.WSD.Scope}
			add("wsd/exposed", portaWSD, plugincontract.SeverityInfo, "WS-Discovery risponde a Probe",
				"Il dispositivo risponde a WS-Discovery su udp/3702 e annuncia tipi e indirizzi dei suoi servizi. Normale per stampanti, telecamere ONVIF e computer Windows nella LAN; esposto oltre il segmento e' sfruttabile per amplificazione: filtrare udp/3702 in ingresso da altre reti.",
				ev, []string{"https://docs.oasis-open.org/ws-dd/discovery/1.1/os/wsdd-discovery-1.1-spec-os.html"})
		}
		for _, proto := range []string{"llmnr", "nbns", "mdns"} {
			if !d.Protocolli[proto+"-query"] {
				continue
			}
			e := sc.Passivo.Emittenti[ip]
			ev := map[string]any{"queries": e.Conteggi[proto], "names": e.Nomi[proto],
				"listen_seconds": int(sc.Passivo.Durata / time.Second)}
			switch proto {
			case "llmnr":
				add("llmnr/query-emitted", portaLLMNR, plugincontract.SeverityMedium, "L'host risolve nomi con LLMNR",
					"L'host ha mandato query LLMNR in multicast: chiunque nel segmento puo' rispondere al posto del server (Responder) e farsi mandare l'hash NTLM dell'utente. Disattivare LLMNR via GPO (Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution) e correggere i nomi che il DNS non risolve.",
					ev, rifLLMNR)
			case "nbns":
				add("nbns/query-emitted", portaNBNS, plugincontract.SeverityMedium, "L'host risolve nomi con NBT-NS in broadcast",
					"L'host ha mandato name query NBT-NS in broadcast: chiunque nel segmento puo' rispondere al posto del server e raccogliere hash NTLM. Disattivare NetBIOS over TCP/IP sulle schede di rete (o via DHCP) e correggere i nomi che il DNS non risolve.",
					ev, rifLLMNR)
			case "mdns":
				add("mdns/query-emitted", portaMDNS, plugincontract.SeverityLow, "L'host risolve nomi con mDNS",
					"L'host ha mandato query mDNS: un attaccante nel segmento puo' rispondere per primo (Responder lo fa anche per mDNS) e dirottare la connessione. Normale per i client Apple e Linux con Avahi; sulle postazioni Windows in dominio va valutato di disattivarlo (EnableMDNS = 0).",
					ev, rifLLMNR)
			}
		}
	}
	return fs
}

func stSSDP(d *Dispositivo) []string {
	out := []string{}
	for _, s := range d.SSDP {
		out = aggiungiUnico(out, s.ST, 16)
	}
	return out
}
