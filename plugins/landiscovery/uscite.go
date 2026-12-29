package main

import (
	"strings"
	"time"
)

// --- uscite ---

func (sc *Scoperta) mappa(o opzioni, completo bool) map[string]any {
	sonde := map[string]any{}
	for nome, c := range sc.Conteggi {
		m := map[string]any{"sent": c.Inviati, "replies": c.Risposte, "hosts": c.Host}
		if c.Errore != "" {
			m["error"] = c.Errore
		}
		sonde[nome] = m
	}
	out := map[string]any{
		"targets": len(sc.bersagli), "responded": len(sc.indice), "probes": sonde,
		"findings_emitted": completo,
	}
	if sc.Passivo != nil {
		p := sc.Passivo
		m := map[string]any{"protocols": p.Protocolli, "seconds": int(p.Durata / time.Second),
			"received": p.Ricevuti, "emitters": len(p.Emittenti), "out_of_scope": p.FuoriScope}
		if len(p.Errori) > 0 {
			m["errors"] = p.Errori
		}
		out["passive"] = m
	}
	if len(sc.Avvisi) > 0 {
		out["warnings"] = sc.Avvisi
	}
	return out
}

func (sc *Scoperta) dispositivi() []any {
	out := []any{}
	for _, ip := range sc.indirizzi() {
		d := sc.indice[ip]
		m := map[string]any{"ip": ip.String(), "host": d.Asset, "type": d.tipo(), "protocols": d.protocolli()}
		if n := d.nome(); n != "" {
			m["name"] = n
		}
		if d.NetBIOS != "" {
			m["netbios_name"] = d.NetBIOS
		}
		if d.Gruppo != "" {
			m["workgroup"] = d.Gruppo
		}
		if len(d.Ruoli) > 0 {
			m["roles"] = d.Ruoli
		}
		if d.MAC != "" {
			m["mac"] = d.MAC
		}
		if len(d.NomiMDNS) > 0 {
			m["mdns_hostnames"] = d.NomiMDNS
		}
		if len(d.TipiMDNS) > 0 {
			m["mdns_services"] = d.TipiMDNS
		}
		if len(d.Istanze) > 0 {
			ist := []any{}
			for _, i := range d.Istanze {
				x := map[string]any{"name": i.Nome, "type": i.Tipo}
				if i.Porta > 0 {
					x["port"], x["target"] = i.Porta, i.Target
				}
				if len(i.TXT) > 0 {
					x["txt"] = i.TXT
				}
				ist = append(ist, x)
			}
			m["mdns_instances"] = ist
		}
		if len(d.SSDP) > 0 {
			ss := []any{}
			for _, s := range d.SSDP {
				ss = append(ss, map[string]any{"st": s.ST, "usn": s.USN, "server": s.Server, "location": s.Location})
			}
			m["ssdp"] = ss
		}
		if u := d.UPnP; u != nil {
			m["upnp"] = map[string]any{"device_types": u.TipiDispositivo, "friendly_name": u.NomeAmichevole,
				"manufacturer": u.Produttore, "model_name": u.Modello, "model_number": u.NumeroModello,
				"model_description": u.Descrizione, "services": u.Servizi}
		}
		if d.ErroreUPnP != "" {
			m["upnp_error"] = d.ErroreUPnP
		}
		if w := d.WSD; w != nil {
			m["wsd"] = map[string]any{"types": w.Tipi, "scopes": w.Scope, "xaddrs": w.XAddrs}
		}
		if mod := d.modello(); mod != "" {
			m["model"] = mod
		}
		if len(d.Query) > 0 {
			m["queries"] = d.Query
		}
		out = append(out, m)
	}
	return out
}

// host ritorna gli asset dei dispositivi, come lista di stringhe per split.
func (sc *Scoperta) host() []any {
	out := []any{}
	for _, ip := range sc.indirizzi() {
		out = append(out, sc.indice[ip].Asset)
	}
	return out
}

// servizi produce le righe nella forma di banner-grab.
func (sc *Scoperta) servizi() []any {
	out := []any{}
	for _, ip := range sc.indirizzi() {
		d := sc.indice[ip]
		riga := func(porta int, proto, servizio, prodotto, versione, origine string) {
			out = append(out, map[string]any{"host": d.Asset, "port": porta, "protocol": proto, "state": "open",
				"service": servizio, "product": prodotto, "version": versione, "source": origine})
		}
		if d.Protocolli["nbns"] {
			riga(portaNBNS, "udp", "netbios-ns", "", "", "nbns")
		}
		if d.Protocolli["mdns"] {
			riga(portaMDNS, "udp", "mdns", "", "", "mdns")
			for _, i := range d.Istanze {
				if i.Porta == 0 || i.Tipo == "" {
					continue
				}
				nome, trasporto, _ := strings.Cut(i.Tipo, ".")
				riga(i.Porta, strings.TrimPrefix(trasporto, "_"), strings.TrimPrefix(nome, "_"), "", "", "mdns")
			}
		}
		if d.Protocolli["ssdp"] {
			var p, v string
			for _, s := range d.SSDP {
				if p, v = prodottoServer(s.Server); p != "" {
					break
				}
			}
			riga(portaSSDP, "udp", "ssdp", p, v, "ssdp")
		}
		if u := d.UPnP; u != nil && d.PortaUPnP > 0 {
			riga(d.PortaUPnP, "tcp", "upnp", strings.TrimSpace(u.Produttore+" "+u.Modello), u.NumeroModello, "upnp")
		}
		if d.Protocolli["wsd"] {
			riga(portaWSD, "udp", "ws-discovery", "", "", "wsd")
			if p := portaXAddr(d.WSD, d.IP); p > 0 {
				riga(p, "tcp", "wsd", d.WSD.Hardware, "", "wsd")
			}
		}
	}
	return out
}

// righe sono le righe della tabella.
func (sc *Scoperta) righe() []map[string]any {
	out := []map[string]any{}
	for _, ip := range sc.indirizzi() {
		d := sc.indice[ip]
		out = append(out, map[string]any{"host": d.Asset, "type": d.tipo(), "name": d.nome(),
			"protocols": strings.Join(d.protocolli(), ", "), "model": d.modello()})
	}
	return out
}
