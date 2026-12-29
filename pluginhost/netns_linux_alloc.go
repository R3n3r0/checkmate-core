//go:build linux

package pluginhost

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"sync/atomic"
	"time"
)

// tokenNetns genera un token esadecimale casuale per nominare le risorse di un
// netns (veth, tabelle nft). In mancanza di crypto/rand ripiega sull'orologio:
// basta l'unicità, non la segretezza.
func tokenNetns() string {
	b := make([]byte, 6)
	if _, err := crand.Read(b); err != nil {
		binary.NativeEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	}
	return hex.EncodeToString(b)
}

// contatoreSottorete assegna un blocco /30 diverso a ogni netns-ambito vivo.
var contatoreSottorete atomic.Uint32

// allocaSottorete ritorna un /30 privato dedicato alla coppia veth, con
// l'indirizzo del gateway (lato container) e quello del plugin. I capi veth lato
// container vivono tutti nel netns del container: i loro indirizzi devono essere
// distinti, da qui il contatore. Il blocco sta in 10.201.0.0/16 (16384 /30, ben
// oltre le esecuzioni contemporanee possibili): la collisione è teorica.
func allocaSottorete() (netip.Prefix, netip.Addr, netip.Addr) {
	i := contatoreSottorete.Add(1) & 0x3fff // 14 bit: 0..16383
	base := [4]byte{10, 201, byte(i >> 6), byte((i & 0x3f) << 2)}
	rete := netip.PrefixFrom(netip.AddrFrom4(base), 30)
	gw := netip.AddrFrom4([4]byte{base[0], base[1], base[2], base[3] + 1})
	plug := netip.AddrFrom4([4]byte{base[0], base[1], base[2], base[3] + 2})
	return rete, gw, plug
}

// chiudiLatoFiglio chiude la copia host del capo di lettura della pipe, dopo la
// Start: da quel momento solo il figlio lo tiene aperto.
func (h *netnsHandle) chiudiLatoFiglio() {
	if h != nil && h.readChild != nil {
		_ = h.readChild.Close()
		h.readChild = nil
	}
}

// configura, dopo la Start, prepara il netns del processo pid e sblocca il
// trampolino. Ogni errore è un errNetnsSetup: il runner ripiega su NetnsOff.
func (h *netnsHandle) configura(pid int) error {
	if h == nil || h.mode == NetnsOff {
		return nil
	}
	h.pid = pid

	var err error
	switch h.mode {
	case NetnsProxy:
		err = h.configuraProxy(pid)
	case NetnsAmbito:
		err = h.configuraAmbito(pid)
	}
	if err != nil {
		return netnsErr("configurazione del netns", err)
	}

	// Via libera al trampolino: da qui prosegue con chroot/drop/seccomp/exec.
	if err := h.vaiAvanti(); err != nil {
		return netnsErr("sblocco del trampolino", err)
	}
	return nil
}
