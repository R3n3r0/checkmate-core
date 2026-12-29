package main

import (
	"net/netip"
	"sort"
	"strings"
)

// --- utilita' sui dispositivi ---

// tipiOrdinati ritorna i protocolli che hanno risposto.
func (d *Dispositivo) protocolli() []string {
	out := []string{}
	for _, p := range []string{"nbns", "mdns", "ssdp", "upnp", "wsd", "llmnr-query", "nbns-query", "mdns-query"} {
		if d.Protocolli[p] {
			out = append(out, p)
		}
	}
	return out
}

func (d *Dispositivo) nome() string {
	if d.NetBIOS != "" {
		return d.NetBIOS
	}
	if len(d.NomiMDNS) > 0 {
		return d.NomiMDNS[0]
	}
	if d.UPnP != nil && d.UPnP.NomeAmichevole != "" {
		return d.UPnP.NomeAmichevole
	}
	if d.WSD != nil && d.WSD.Nome != "" {
		return d.WSD.Nome
	}
	return ""
}

func (d *Dispositivo) modello() string {
	if d.UPnP != nil {
		if m := strings.TrimSpace(d.UPnP.Produttore + " " + d.UPnP.Modello); m != "" {
			return m
		}
	}
	if d.WSD != nil && d.WSD.Hardware != "" {
		return d.WSD.Hardware
	}
	for _, i := range d.Istanze {
		for _, t := range i.TXT {
			if k, v, ok := strings.Cut(t, "="); ok && (strings.EqualFold(k, "ty") || strings.EqualFold(k, "md") || strings.EqualFold(k, "model")) && v != "" {
				return v
			}
		}
	}
	return ""
}

// tipo stima il tipo di dispositivo dai servizi annunciati. La stima va in
// devices, mai nei finding: serve a instradare (filtri, list-ops).
func (d *Dispositivo) tipo() string {
	ha := func(sottostringhe ...string) bool {
		var testi []string
		testi = append(testi, d.TipiMDNS...)
		for _, s := range d.SSDP {
			testi = append(testi, s.ST)
		}
		if d.UPnP != nil {
			testi = append(testi, d.UPnP.TipiDispositivo...)
			testi = append(testi, d.UPnP.Servizi...)
		}
		if d.WSD != nil {
			testi = append(testi, d.WSD.Tipi...)
			testi = append(testi, d.WSD.Scope...)
		}
		for _, t := range testi {
			t = strings.ToLower(t)
			for _, s := range sottostringhe {
				if strings.Contains(t, s) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case d.igd():
		return "router"
	case ha("_ipp.", "_ipps.", "_printer.", "_pdl-datastream.", "device:printer", "printdevicetype", "printerservicetype", "scanner"):
		return "printer"
	case ha("networkvideotransmitter", "onvif", "_rtsp.", "digitalsecuritycamera"):
		return "camera"
	case ha("_afpovertcp.", "_nfs.", "_adisk.", "device:mediaserver", "_smb."):
		if contiene(d.Ruoli, "file-server") && d.WSD != nil && contieneSotto(d.WSD.Tipi, "computer") {
			return "computer"
		}
		return "nas"
	case ha("_googlecast.", "_airplay.", "_raop.", "mediarenderer", "_spotify-connect."):
		return "media"
	case ha("pub:computer", "computer") || contiene(d.Ruoli, "file-server") || contiene(d.Ruoli, "domain-controller"):
		return "computer"
	}
	return "unknown"
}

func contieneSotto(xs []string, s string) bool {
	for _, x := range xs {
		if strings.Contains(strings.ToLower(x), s) {
			return true
		}
	}
	return false
}

// igd dice se il dispositivo e' un router UPnP Internet Gateway Device: lo
// dice il tipo nelle risposte SSDP o nel descrittore, o la presenza dei
// servizi WANIPConnection o WANPPPConnection.
func (d *Dispositivo) igd() bool {
	segni := []string{"device:internetgatewaydevice", "service:wanipconnection", "service:wanpppconnection"}
	for _, s := range d.SSDP {
		for _, x := range segni {
			if strings.Contains(strings.ToLower(s.ST), x) {
				return true
			}
		}
	}
	if d.UPnP != nil {
		for _, t := range append(append([]string{}, d.UPnP.TipiDispositivo...), d.UPnP.Servizi...) {
			for _, x := range segni {
				if strings.Contains(strings.ToLower(t), x) {
					return true
				}
			}
		}
	}
	return false
}

// indirizzi elenca gli IP dei dispositivi in ordine.
func (sc *Scoperta) indirizzi() []netip.Addr {
	out := append([]netip.Addr(nil), sc.ordine...)
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}
