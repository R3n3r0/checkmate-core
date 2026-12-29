package main

// --- NBNS (RFC 1002, 4.2.17-18) ---

import (
	"encoding/binary"
	"net"
	"strings"
)

// nomeJolly e' "*" seguito da 15 byte nulli, nella codifica di primo livello.
var nomeJolly = codificaNetBIOS("*", 0x00, 0x00)

// codificaNetBIOS codifica un nome di 15 caratteri piu' il suffisso: ogni
// nibble diventa una lettera da 'A' a 'P'.
func codificaNetBIOS(nome string, riempi, suffisso byte) []byte {
	b := make([]byte, 16)
	for i := range b[:15] {
		b[i] = riempi
	}
	copy(b, nome)
	b[15] = suffisso
	out := []byte{32}
	for _, c := range b {
		out = append(out, 'A'+c>>4, 'A'+c&0x0f)
	}
	return append(out, 0)
}

func pacchettoNBNS(bersaglio) []byte {
	b := append(idCasuale(2), 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
	b = append(b, nomeJolly...)
	return append(b, 0x00, 0x21, 0x00, 0x01) // NBSTAT, IN
}

// saltaNome salta un nome DNS (etichette o puntatore) da off.
func saltaNome(b []byte, off int) (int, bool) {
	for i := 0; i < 64 && off < len(b); i++ {
		l := int(b[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xc0 == 0xc0:
			return off + 2, off+2 <= len(b)
		}
		off += 1 + l
	}
	return 0, false
}

// Ruoli NetBIOS dai suffissi (MS-NBTE e la tabella di nbtstat).
func ruoloNetBIOS(suffisso byte, gruppo bool) string {
	switch {
	case suffisso == 0x20 && !gruppo:
		return "file-server"
	case suffisso == 0x1c && gruppo:
		return "domain-controller"
	case suffisso == 0x1b && !gruppo:
		return "domain-master-browser"
	case suffisso == 0x1d && !gruppo:
		return "master-browser"
	}
	return ""
}

// interpretaNBNS legge la risposta NBSTAT: i nomi registrati e il MAC. I
// nomi con suffisso 0x03 (servizio Messenger) diversi dal nome della
// macchina sono utenti collegati: non si conservano.
func interpretaNBNS(d *Dispositivo, b []byte) bool {
	// Risposta (QR), opcode query, nessuna domanda (le risposte NBNS non la
	// ripetono) e almeno un record.
	if len(b) < 12 || b[2]&0x80 == 0 || (b[2]>>3)&0x0f != 0 ||
		binary.BigEndian.Uint16(b[4:]) != 0 || binary.BigEndian.Uint16(b[6:]) == 0 {
		return false
	}
	off, ok := saltaNome(b, 12)
	if !ok || off+10 > len(b) || binary.BigEndian.Uint16(b[off:]) != 0x21 {
		return false
	}
	off += 10
	if off >= len(b) {
		return false
	}
	n := int(b[off])
	off++
	if off+18*n > len(b) {
		return false
	}
	for i := 0; i < n; i++ {
		r := b[off+18*i : off+18*i+18]
		nome := pulisci(strings.TrimRight(string(r[:15]), " \x00"), 15)
		suffisso, gruppo := r[15], r[16]&0x80 != 0
		// Il suffisso 0x03 (Messenger) porta anche i nomi degli utenti
		// collegati: dati personali che non servono, e non si leggono.
		switch {
		case suffisso == 0x00 && !gruppo && d.NetBIOS == "":
			d.NetBIOS = nome
		case suffisso == 0x00 && gruppo && d.Gruppo == "":
			d.Gruppo = nome
		}
		if ruolo := ruoloNetBIOS(suffisso, gruppo); ruolo != "" {
			d.Ruoli = aggiungiUnico(d.Ruoli, ruolo, 8)
		}
	}
	off += 18 * n
	if off+6 <= len(b) {
		mac := b[off : off+6]
		if !tuttiZero(mac) {
			d.MAC = net.HardwareAddr(mac).String()
		}
	}
	return true
}

func tuttiZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
