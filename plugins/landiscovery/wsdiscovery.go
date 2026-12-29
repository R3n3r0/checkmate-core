package main

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func portaURL(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

// --- WS-Discovery ---

// RispostaWSD e' l'insieme delle ProbeMatch di un dispositivo.
type RispostaWSD struct {
	Tipi   []string
	Scope  []string
	XAddrs []string
	// Da scope ONVIF: nome e hardware.
	Nome     string
	Hardware string
}

type envelopeWSD struct {
	Body struct {
		ProbeMatches struct {
			ProbeMatch []struct {
				Types  string `xml:"Types"`
				Scopes string `xml:"Scopes"`
				XAddrs string `xml:"XAddrs"`
			} `xml:"ProbeMatch"`
		} `xml:"ProbeMatches"`
	} `xml:"Body"`
}

// tipoLocale toglie il prefisso di namespace: "wsdp:Device" -> "Device".
func tipoLocale(q string) string {
	if _, l, ok := strings.Cut(q, ":"); ok {
		return l
	}
	return q
}

func interpretaWSD(d *Dispositivo, b []byte) bool {
	var e envelopeWSD
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if dec.Decode(&e) != nil || len(e.Body.ProbeMatches.ProbeMatch) == 0 {
		return false
	}
	if d.WSD == nil {
		d.WSD = &RispostaWSD{}
	}
	w := d.WSD
	for _, pm := range e.Body.ProbeMatches.ProbeMatch {
		for _, t := range strings.Fields(pm.Types) {
			w.Tipi = aggiungiUnico(w.Tipi, pulisci(tipoLocale(t), 80), maxWSD)
		}
		for _, s := range strings.Fields(pm.Scopes) {
			s = pulisci(s, 200)
			w.Scope = aggiungiUnico(w.Scope, s, maxWSD)
			if v, ok := strings.CutPrefix(s, "onvif://www.onvif.org/name/"); ok && w.Nome == "" {
				w.Nome = pulisci(decodifica(v), 80)
			}
			if v, ok := strings.CutPrefix(s, "onvif://www.onvif.org/hardware/"); ok && w.Hardware == "" {
				w.Hardware = pulisci(decodifica(v), 80)
			}
		}
		for _, x := range strings.Fields(pm.XAddrs) {
			w.XAddrs = aggiungiUnico(w.XAddrs, pulisci(x, 200), maxWSD)
		}
	}
	return true
}

func decodifica(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

// portaXAddr legge la porta della prima XAddr che punta all'indirizzo.
func portaXAddr(w *RispostaWSD, ip netip.Addr) int {
	for _, x := range w.XAddrs {
		if u, ok := locationAmmessa(x, ip); ok {
			return portaURL(u)
		}
	}
	return 0
}
