package main

import (
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// --- SSDP (UPnP Device Architecture 1.1, 1.3.2) ---

// RispostaSSDP e' una risposta a M-SEARCH.
type RispostaSSDP struct {
	ST, USN, Server, Location string
}

func pacchettoSSDP(b bersaglio) []byte {
	// M-SEARCH unicast: HOST e' l'indirizzo del dispositivo e MX non c'e'.
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: " + net.JoinHostPort(b.ip.String(), strconv.Itoa(portaSSDP)) + "\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"ST: ssdp:all\r\n" +
		"USER-AGENT: checkmate/0.1 UPnP/1.1 lan-discovery/0.1\r\n\r\n")
}

func interpretaSSDP(d *Dispositivo, b []byte) bool {
	righe := strings.Split(string(b), "\r\n")
	if len(righe) < 2 || !strings.HasPrefix(righe[0], "HTTP/1.") || !strings.Contains(righe[0], " 200") {
		return false
	}
	var r RispostaSSDP
	for _, l := range righe[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "ST":
			r.ST = pulisci(v, 200)
		case "USN":
			r.USN = pulisci(v, 200)
		case "SERVER":
			r.Server = pulisci(v, 200)
		case "LOCATION":
			r.Location = pulisci(v, 500)
		}
	}
	if r.ST == "" && r.USN == "" && r.Location == "" {
		return false
	}
	for _, x := range d.SSDP {
		if x.ST == r.ST && x.USN == r.USN {
			return true
		}
	}
	d.SSDP = append(d.SSDP, r)
	return true
}

// prodottoServer legge il prodotto dal SERVER di SSDP ("Linux/4.14
// UPnP/1.0 MiniUPnPd/2.1"): l'ultimo token nome/versione che non sia il
// sistema operativo o la versione di UPnP.
func prodottoServer(s string) (string, string) {
	var prodotto, versione string
	for _, t := range strings.Fields(strings.ReplaceAll(s, ",", " ")) {
		n, v, ok := strings.Cut(t, "/")
		if !ok || n == "" {
			continue
		}
		switch strings.ToLower(n) {
		case "upnp", "dlnadoc", "linux", "windows", "unix", "posix", "freebsd", "darwin":
			continue
		}
		prodotto, versione = n, v
	}
	return prodotto, versione
}

// --- WS-Discovery (OASIS WS-Discovery 1.0/2005-04) ---

func uuid() string {
	b := idCasuale(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func pacchettoWSD(bersaglio) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + uuid() + `</wsa:MessageID></soap:Header>` +
		`<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>`)
}
