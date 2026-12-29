package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// udpFinto avvia un responder UDP sul loopback. rispondi riceve la
// richiesta e ritorna i datagrammi da mandare indietro; con daAltraPorta le
// risposte partono da un secondo socket, come fanno molti dispositivi SSDP.
func udpFinto(t *testing.T, daAltraPorta bool, rispondi func([]byte) [][]byte) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	uscita := c
	if daAltraPorta {
		if uscita, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { uscita.Close() })
	}
	go func() {
		buf := make([]byte, 9000)
		for {
			n, da, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for _, r := range rispondi(append([]byte(nil), buf[:n]...)) {
				uscita.WriteToUDP(r, da)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func portaUDPMuta(t *testing.T) int {
	return udpFinto(t, false, func([]byte) [][]byte { return nil })
}

// rispostaNBSTAT costruisce la risposta NBSTAT di WS01 nel gruppo CORP, con
// un utente collegato (suffisso 0x03) che il plugin non deve conservare.
func rispostaNBSTAT(req []byte) [][]byte {
	b := []byte{req[0], req[1], 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0}
	b = append(b, nomeJolly...)
	b = append(b, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0)
	nome := func(n string, suffisso byte, gruppo bool) []byte {
		r := []byte(fmt.Sprintf("%-15s", n))
		r = append(r, suffisso)
		if gruppo {
			return append(r, 0x84, 0x00)
		}
		return append(r, 0x04, 0x00)
	}
	var dati []byte
	dati = append(dati, 4)
	dati = append(dati, nome("WS01", 0x00, false)...)
	dati = append(dati, nome("CORP", 0x00, true)...)
	dati = append(dati, nome("WS01", 0x20, false)...)
	dati = append(dati, nome("MARIO.ROSSI", 0x03, false)...)
	dati = append(dati, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
	dati = append(dati, make([]byte, 40)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(dati)))
	return [][]byte{append(b, dati...)}
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// rispostaMDNS risponde ai due passi di DNS-SD per una stampante.
func rispostaMDNS(t *testing.T) func([]byte) [][]byte {
	return func(req []byte) [][]byte {
		q := new(dns.Msg)
		if q.Unpack(req) != nil || len(q.Question) == 0 {
			return nil
		}
		m := new(dns.Msg)
		m.SetReply(q)
		m.Question = nil
		for _, d := range q.Question {
			switch d.Name {
			case nomeServizi:
				m.Answer = append(m.Answer, rr(t, nomeServizi+" 10 IN PTR _ipp._tcp.local."), rr(t, nomeServizi+" 10 IN PTR _http._tcp.local."))
			case "1.0.0.127.in-addr.arpa.":
				m.Answer = append(m.Answer, rr(t, "1.0.0.127.in-addr.arpa. 10 IN PTR stampante.local."))
			case "_ipp._tcp.local.":
				m.Answer = append(m.Answer, rr(t, `_ipp._tcp.local. 10 IN PTR Ufficio\ 2._ipp._tcp.local.`))
				m.Extra = append(m.Extra,
					rr(t, `Ufficio\ 2._ipp._tcp.local. 10 IN SRV 0 0 631 stampante.local.`),
					rr(t, `Ufficio\ 2._ipp._tcp.local. 10 IN TXT "ty=HP LaserJet M404" "rp=ipp/print"`),
					rr(t, "stampante.local. 10 IN A 127.0.0.1"))
			}
		}
		b, _ := m.Pack()
		return [][]byte{b}
	}
}

const descrittoreIGD = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
  <friendlyName>Router di casa</friendlyName>
  <manufacturer>ACME</manufacturer>
  <modelName>Gateway 3000</modelName>
  <modelNumber>3.2.1</modelNumber>
  <deviceList><device>
   <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
   <deviceList><device>
    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
    <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service></serviceList>
   </device></deviceList>
  </device></deviceList>
 </device>
</root>`

func rispostaSSDP(location string) func([]byte) [][]byte {
	return func(req []byte) [][]byte {
		if !strings.HasPrefix(string(req), "M-SEARCH * HTTP/1.1\r\n") || !strings.Contains(string(req), "ssdp:discover") {
			return nil
		}
		r := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
			"USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nEXT:\r\n" +
			"SERVER: Linux/4.14 UPnP/1.0 MiniUPnPd/2.1\r\nLOCATION: " + location + "\r\n\r\n"
		return [][]byte{[]byte(r)}
	}
}

func rispostaWSD(req []byte) [][]byte {
	if !strings.Contains(string(req), "Probe") {
		return nil
	}
	return [][]byte{[]byte(`<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>
<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Camera%20Ingresso onvif://www.onvif.org/hardware/DS-2CD2143G0-I</d:Scopes>
<d:XAddrs>http://127.0.0.1:8899/onvif/device_service</d:XAddrs>
</d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>`)}
}
