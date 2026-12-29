package main

// Il descrittore UPnP e le risposte WS-Discovery sono XML scritti da un
// dispositivo: encoding/xml non risolve entita' esterne (niente XXE), e i
// tetti limitano byte, profondita' e quantita' di elementi letti.
//
// Il descrittore si scarica solo dall'indirizzo che ha risposto a SSDP: una
// LOCATION che punta altrove (un altro host, un nome) si ignora, perche'
// farebbe uscire lo scanner verso una destinazione scelta dal dispositivo.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"go-va-continous-scanner/plugins/netguard"
)

const (
	maxDescrittore  = 256 << 10
	maxDispositiviX = 32
	maxServiziX     = 64
	maxWSD          = 16
)

// DescrittoreUPnP sono i campi del descrittore che servono.
type DescrittoreUPnP struct {
	TipiDispositivo []string
	NomeAmichevole  string
	Produttore      string
	Modello         string
	NumeroModello   string
	Descrizione     string
	Servizi         []string
}

type dispositivoXML struct {
	DeviceType       string           `xml:"deviceType"`
	FriendlyName     string           `xml:"friendlyName"`
	Manufacturer     string           `xml:"manufacturer"`
	ModelName        string           `xml:"modelName"`
	ModelNumber      string           `xml:"modelNumber"`
	ModelDescription string           `xml:"modelDescription"`
	Services         []servizioXML    `xml:"serviceList>service"`
	Devices          []dispositivoXML `xml:"deviceList>device"`
}

type servizioXML struct {
	ServiceType string `xml:"serviceType"`
}

// leggiDescrittore interpreta il descrittore: il dispositivo radice e,
// per tipi e servizi, quelli annidati (un IGD ha WANDevice e
// WANConnectionDevice dentro).
func leggiDescrittore(b []byte) (*DescrittoreUPnP, error) {
	var radice struct {
		Device dispositivoXML `xml:"device"`
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&radice); err != nil {
		return nil, fmt.Errorf("descrittore non leggibile")
	}
	r := radice.Device
	if r.DeviceType == "" {
		return nil, fmt.Errorf("descrittore senza deviceType")
	}
	d := &DescrittoreUPnP{
		NomeAmichevole: pulisci(r.FriendlyName, 120), Produttore: pulisci(r.Manufacturer, 80),
		Modello: pulisci(r.ModelName, 120), NumeroModello: pulisci(r.ModelNumber, 60),
		Descrizione: pulisci(r.ModelDescription, 200),
	}
	var visita func(x dispositivoXML, prof int)
	visita = func(x dispositivoXML, prof int) {
		if prof > 4 {
			return
		}
		d.TipiDispositivo = aggiungiUnico(d.TipiDispositivo, pulisci(x.DeviceType, 120), maxDispositiviX)
		for _, s := range x.Services {
			d.Servizi = aggiungiUnico(d.Servizi, pulisci(s.ServiceType, 120), maxServiziX)
		}
		for _, f := range x.Devices {
			visita(f, prof+1)
		}
	}
	visita(r, 0)
	return d, nil
}

// locationAmmessa ritorna la URL della LOCATION se punta all'indirizzo che
// ha risposto, in http o https.
func locationAmmessa(loc string, ip netip.Addr) (*url.URL, bool) {
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil, false
	}
	h, err := netip.ParseAddr(u.Hostname())
	if err != nil || h.Unmap() != ip {
		return nil, false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, false
		}
	}
	return u, true
}

// clientDescrittore e' un client netguard che non segue redirect: un
// redirect porterebbe fuori dall'indirizzo che ha risposto. Il certificato
// non si verifica: e' quasi sempre autofirmato, e non si manda nulla.
func clientDescrittore(o opzioni) *http.Client {
	t := netguard.Transport()
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // descrittore pubblico, nessun dato inviato
	t.DisableKeepAlives = true
	t.ResponseHeaderTimeout = o.timeout
	return &http.Client{
		Transport:     t,
		Timeout:       2 * o.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// scaricaDescrittori scarica, uno alla volta, il descrittore dei dispositivi
// che hanno risposto a SSDP.
func scaricaDescrittori(ctx context.Context, o opzioni, sc *Scoperta) {
	hc := clientDescrittore(o)
	c := &Conteggio{}
	sc.Conteggi["upnp"] = c
	for _, ip := range sc.indirizzi() {
		d := sc.indice[ip]
		if len(d.SSDP) == 0 || ctx.Err() != nil {
			continue
		}
		var u *url.URL
		for _, r := range d.SSDP {
			if x, ok := locationAmmessa(r.Location, d.IP); ok {
				u = x
				break
			}
		}
		if u == nil {
			if d.SSDP[0].Location != "" {
				d.ErroreUPnP = "LOCATION verso un altro indirizzo: non scaricata"
			}
			continue
		}
		if attendi(ctx, o.intervallo) != nil {
			return
		}
		c.Inviati++
		desc, err := scaricaDescrittore(ctx, hc, u)
		if err != nil {
			d.ErroreUPnP = err.Error()
			continue
		}
		d.UPnP = desc
		d.PortaUPnP = portaURL(u)
		d.Protocolli["upnp"] = true
		c.Risposte++
		c.Host++
	}
}

func scaricaDescrittore(ctx context.Context, hc *http.Client, u *url.URL) (*DescrittoreUPnP, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("richiesta non valida")
	}
	req.Header.Set("User-Agent", "checkmate-lan-discovery/0.1")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("descrittore non scaricato: %v", netguard.SenzaURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("descrittore: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDescrittore+1))
	if err != nil {
		return nil, fmt.Errorf("descrittore interrotto")
	}
	if len(b) > maxDescrittore {
		return nil, fmt.Errorf("descrittore oltre %d KiB", maxDescrittore>>10)
	}
	return leggiDescrittore(b)
}
