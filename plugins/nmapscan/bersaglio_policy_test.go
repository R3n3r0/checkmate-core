package main

import (
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/services/policy"
)

// Il caso 3 della review: nmap-scan accetta "nome/N" e scansiona la rete /N
// intorno all'IP del nome, mentre la policy, con plugincontract.HostOf,
// controllava il solo nome. Per ogni valore che sia nmap-scan (Argomenti)
// sia la policy accettano, la policy controlla quello che nmap scansiona:
// la stessa rete per un CIDR, lo stesso host altrimenti. host:porta non
// c'è: nmap-scan lo passa com'è e nmap non lo risolve.
func TestStessoBersaglioDellaPolicy(t *testing.T) {
	for _, v := range []string{
		"ok.example.com", "OK.example.com.", "10.1.0.5", "10.1.0.0/28", "10.1.0.7/24", "2001:db8::1", "2001:db8::/120",
		"ok.example.com/16", "ok.example.com/24", "0x7f.1", "2130706433",
		"10.1.5", "workflow", "ok.example.com.evil.com", "a_b.example.com", "::ffff:10.1.0.5",
	} {
		args, err := Argomenti(config{}, v)
		h, rete, ok := policy.BersaglioDi(v, policy.TipoHost)
		if err != nil || !ok {
			continue
		}
		scansionato := args[len(args)-1]
		if strings.Contains(scansionato, "/") {
			p, err := netip.ParsePrefix(scansionato)
			if err != nil || !rete || p.Masked().String() != h {
				t.Errorf("%q: nmap scansiona la rete %q, la policy controlla %q (rete %v)", v, scansionato, h, rete)
			}
			continue
		}
		atteso := strings.ToLower(strings.TrimSuffix(scansionato, "."))
		if a, err := netip.ParseAddr(scansionato); err == nil {
			atteso = a.Unmap().String()
		}
		if rete || atteso != h {
			t.Errorf("%q: nmap scansiona %q, la policy controlla %q (rete %v)", v, scansionato, h, rete)
		}
	}
	for _, v := range []string{"ok.example.com/16", "ok.example.com/24"} {
		if _, err := Argomenti(config{}, v); err != nil {
			t.Fatalf("%q: nmap-scan lo rifiuta (%v): il caso della review non vale più", v, err)
		}
		if _, _, ok := policy.BersaglioDi(v, policy.TipoHost); ok {
			t.Errorf("%q: atteso ambiguo", v)
		}
	}
}
