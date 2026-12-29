package pluginhost

import (
	"net/netip"
	"strings"
)

// ----------------------------------------------------------------------------
// Parsing minimale dei messaggi DNS (modalità NetnsAmbito): il forwarder deve
// conoscere il nome chiesto (per confrontarlo con l'ambito) e gli indirizzi
// A/AAAA della risposta (per aggiungerli al set nft con un timeout breve). È
// PURO e testabile su macOS.
// ----------------------------------------------------------------------------

const (
	dnsTipoA    = 1
	dnsTipoAAAA = 28
)

// nomeDomandaDNS estrae il QNAME della prima domanda di un messaggio DNS, in
// minuscolo e senza punto finale. Ritorna ("", false) se il messaggio è
// malformato o non ha domande. Le etichette compresse non compaiono nella
// domanda: qui non si seguono i puntatori.
func nomeDomandaDNS(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	qd := int(msg[4])<<8 | int(msg[5])
	if qd < 1 {
		return "", false
	}
	nome, _, ok := leggiNomeDNS(msg, 12)
	if !ok || nome == "" {
		return "", false
	}
	return strings.ToLower(strings.TrimSuffix(nome, ".")), true
}

// leggiNomeDNS legge un nome DNS a partire da off, seguendo al più un livello
// di puntatori di compressione. Ritorna il nome, l'offset subito dopo il nome
// (non dopo il puntatore) e se la lettura è riuscita.
func leggiNomeDNS(msg []byte, off int) (string, int, bool) {
	var labels []string
	pos := off
	dopo := -1
	salti := 0
	for {
		if pos < 0 || pos >= len(msg) {
			return "", 0, false
		}
		l := int(msg[pos])
		if l == 0 {
			pos++
			if dopo < 0 {
				dopo = pos
			}
			break
		}
		if l&0xc0 == 0xc0 { // puntatore di compressione
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			if dopo < 0 {
				dopo = pos + 2
			}
			salti++
			if salti > 16 {
				return "", 0, false
			}
			pos = (l&0x3f)<<8 | int(msg[pos+1])
			continue
		}
		pos++
		if pos+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	return strings.Join(labels, "."), dopo, true
}

// indirizziRispostaDNS estrae gli indirizzi A/AAAA dalla sezione risposte di un
// messaggio DNS. Serve al forwarder per aggiungere al set nft esattamente gli IP
// consegnati allo strumento (niente finestra di rebinding). Un messaggio
// malformato dà una lista vuota, mai un panic.
func indirizziRispostaDNS(msg []byte) []netip.Addr {
	if len(msg) < 12 {
		return nil
	}
	qd := int(msg[4])<<8 | int(msg[5])
	an := int(msg[6])<<8 | int(msg[7])
	pos := 12
	// Salta le domande.
	for i := 0; i < qd; i++ {
		_, dopo, ok := leggiNomeDNS(msg, pos)
		if !ok {
			return nil
		}
		pos = dopo + 4 // qtype(2) + qclass(2)
	}
	var out []netip.Addr
	for i := 0; i < an; i++ {
		_, dopo, ok := leggiNomeDNS(msg, pos)
		if !ok {
			return out
		}
		pos = dopo
		if pos+10 > len(msg) {
			return out
		}
		tipo := int(msg[pos])<<8 | int(msg[pos+1])
		rdlen := int(msg[pos+8])<<8 | int(msg[pos+9])
		pos += 10
		if pos+rdlen > len(msg) {
			return out
		}
		switch {
		case tipo == dnsTipoA && rdlen == 4:
			out = append(out, netip.AddrFrom4([4]byte{msg[pos], msg[pos+1], msg[pos+2], msg[pos+3]}))
		case tipo == dnsTipoAAAA && rdlen == 16:
			var b [16]byte
			copy(b[:], msg[pos:pos+16])
			out = append(out, netip.AddrFrom16(b))
		}
		pos += rdlen
	}
	return out
}
