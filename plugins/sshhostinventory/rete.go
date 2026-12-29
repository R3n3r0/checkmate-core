package main

import (
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ParseSS legge "ss -H -tuln": Netid State Recv-Q Send-Q Locale Remoto.
func ParseSS(b []byte) []Socket {
	var out []Socket
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		proto := strings.ToLower(f[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		locale := f[4]
		i := strings.LastIndex(locale, ":")
		if i < 0 {
			continue
		}
		porta, err := strconv.Atoi(locale[i+1:])
		if err != nil || porta < 1 || porta > 65535 {
			continue
		}
		ind := strings.TrimSuffix(strings.TrimPrefix(locale[:i], "["), "]")
		if j := strings.Index(ind, "%"); j >= 0 {
			ind = ind[:j]
		}
		out = append(out, nuovoSocket(proto, ind, porta))
	}
	return dedupSocket(out)
}

// ParseProcNet legge /proc/net/{tcp,udp}{,6}: indirizzo locale in esadecimale
// (gruppi di 4 byte in ordine little-endian), porta in esadecimale, stato
// 0A (LISTEN) per TCP e 07 (non connesso) per UDP.
func ParseProcNet(b []byte, proto string) []Socket {
	var out []Socket
	for i, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 4 {
			continue
		}
		atteso := "0A"
		if proto == "udp" {
			atteso = "07"
		}
		if strings.ToUpper(f[3]) != atteso {
			continue
		}
		hexInd, hexPorta, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(hexPorta, 16, 16)
		if err != nil || p == 0 {
			continue
		}
		raw, err := hex.DecodeString(hexInd)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		for j := 0; j+4 <= len(raw); j += 4 {
			raw[j], raw[j+1], raw[j+2], raw[j+3] = raw[j+3], raw[j+2], raw[j+1], raw[j]
		}
		a, _ := netip.AddrFromSlice(raw)
		out = append(out, nuovoSocket(proto, a.Unmap().String(), int(p)))
	}
	return out
}

func nuovoSocket(proto, ind string, porta int) Socket {
	s := Socket{Proto: proto, Indirizzo: campo(ind, 64), Porta: porta}
	if a, err := netip.ParseAddr(s.Indirizzo); err == nil {
		s.Locale = a.Unmap().IsLoopback()
	} else if s.Indirizzo == "localhost" {
		s.Locale = true
	}
	return s
}

func dedupSocket(l []Socket) []Socket {
	visti := map[string]bool{}
	out := make([]Socket, 0, len(l))
	for _, s := range l {
		k := s.Proto + "|" + s.Indirizzo + "|" + strconv.Itoa(s.Porta)
		if !visti[k] {
			visti[k] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		if out[i].Porta != out[j].Porta {
			return out[i].Porta < out[j].Porta
		}
		return out[i].Indirizzo < out[j].Indirizzo
	})
	return out
}
