package main

// I controlli dell'allowlist che aprono una connessione TCP: la raggiungibilità
// di un servizio (una connessione subito chiusa) e il connection setup X11
// senza autorizzazione.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// --- (d) raggiungibilità di un servizio -------------------------------------

func controlloReachability(ctx context.Context, p parametri, f plugincontract.Finding, _ Scelta) (bool, string, map[string]any, error) {
	h := findingkit.Host(f.Asset)
	pr := findingkit.Porta(f)
	if h == "" || pr <= 0 {
		return false, "", map[string]any{"errore": "asset senza host o porta"}, errSenzaBersaglio
	}
	addr := net.JoinHostPort(h, strconv.Itoa(pr))
	prova := map[string]any{"bersaglio": addr}
	conn, err := netguard.Dialer(p.timeout).DialContext(ctx, "tcp", addr)
	if err != nil {
		prova["errore"] = netguard.SenzaURL(err).Error()
		prova["raggiungibile"] = false
		return false, addr, prova, nil // non raggiungibile = non confermato, non un errore d'esecuzione
	}
	_ = conn.Close() // chiusa subito: nessun dato inviato
	prova["raggiungibile"] = true
	return true, addr, prova, nil
}

// --- (e) connection setup X11 senza autorizzazione --------------------------

func primoDisplayAmmesso(p parametri) int {
	ds := make([]int, 0, len(p.x11))
	for d := range p.x11 {
		ds = append(ds, d)
	}
	if len(ds) == 0 {
		return 0
	}
	sort.Ints(ds)
	return ds[0]
}

func controlloX11(ctx context.Context, p parametri, f plugincontract.Finding, s Scelta) (bool, string, map[string]any, error) {
	h := findingkit.Host(f.Asset)
	if h == "" {
		return false, "", map[string]any{"errore": "asset senza host"}, errSenzaBersaglio
	}
	display := s.X11Display
	if !p.x11[display] {
		// Il display scelto non è fra quelli ammessi dalla config: usa il primo.
		display = primoDisplayAmmesso(p)
	}
	porta := 6000 + display
	addr := net.JoinHostPort(h, strconv.Itoa(porta))
	prova := map[string]any{"bersaglio": addr, "display": display}
	conn, err := netguard.Dialer(p.timeout).DialContext(ctx, "tcp", addr)
	if err != nil {
		prova["errore"] = netguard.SenzaURL(err).Error()
		return false, addr, prova, nil
	}
	defer conn.Close()
	scadenza := time.Now().Add(p.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(scadenza) {
		scadenza = d
	}
	_ = conn.SetDeadline(scadenza)

	esito, versione, fornitore, motivo, err := dialogoX11(conn)
	if err != nil {
		prova["errore"] = "setup X11 non riuscito: " + findingkit.Tronca(err.Error(), 120)
		return false, addr, prova, nil
	}
	prova["setup"] = int(esito)
	prova["versione"] = versione
	esposto := false
	switch esito {
	case 0:
		prova["giudizio"] = "rifiutata: serve autorizzazione (NON esposto)"
	case 1:
		esposto = true
		prova["giudizio"] = "accettata: accesso X11 NON autenticato (ESPOSTO)"
		if fornitore != "" {
			prova["fornitore"] = fornitore
		}
	case 2:
		prova["giudizio"] = "serve ulteriore autenticazione (NON esposto)"
	}
	if motivo != "" {
		prova["motivo"] = findingkit.Tronca(motivo, maxProvaTesto)
	}
	return esposto, addr, prova, nil
}

// dialogoX11 manda il connection setup X11 senza dati di autorizzazione (byte
// order little endian 'l', protocollo 11.0, auth vuota) e legge l'esito dal
// primo byte: 0 rifiutata, 1 accettata, 2 ulteriore auth. Non legge lo schermo,
// non elenca finestre, non invia input: dopo la risposta la connessione si
// chiude. Ricalca plugins/remoteaccess, qui autonomo.
func dialogoX11(c io.ReadWriter) (esito uint8, versione, fornitore, motivo string, err error) {
	if _, err = c.Write([]byte{'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return 0, "", "", "", err
	}
	var h [8]byte
	if _, err = io.ReadFull(c, h[:]); err != nil {
		return 0, "", "", "", err
	}
	if h[0] > 2 {
		return 0, "", "", "", fmt.Errorf("risposta non X11 (%d)", h[0])
	}
	maggiore := binary.LittleEndian.Uint16(h[2:4])
	if h[0] != 2 && maggiore != 11 {
		return 0, "", "", "", fmt.Errorf("versione del protocollo X %d: non sembra X11", maggiore)
	}
	esito = h[0]
	versione = fmt.Sprintf("%d.%d", maggiore, binary.LittleEndian.Uint16(h[4:6]))
	n := int(binary.LittleEndian.Uint16(h[6:8])) * 4
	if n > maxX11Dati {
		n = maxX11Dati
	}
	dati := make([]byte, n)
	k, e := io.ReadFull(c, dati)
	if e != nil && k == 0 && n > 0 {
		return 0, "", "", "", e
	}
	dati = dati[:k]
	switch esito {
	case 0:
		l := int(h[1])
		if l > len(dati) {
			l = len(dati)
		}
		motivo = ripulisci(string(dati[:l]))
	case 1:
		if len(dati) >= 24 {
			v := int(binary.LittleEndian.Uint16(dati[16:18]))
			if 32+v <= len(dati) {
				fornitore = ripulisci(string(dati[32 : 32+v]))
			}
		}
	case 2:
		motivo = ripulisci(string(dati))
	}
	return esito, versione, fornitore, motivo, nil
}

func ripulisci(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, s))
}
