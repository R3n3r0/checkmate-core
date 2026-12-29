package main

import (
	"net/netip"
	"strings"
	"testing"

	"go-va-continous-scanner/services/policy"
)

// valoriDaConfrontare sono le URL e gli host che un campo url può avere:
// legittimi e i casi della review del passo 6 (DESIGN-POLICY.md §6).
var valoriDaConfrontare = []string{
	"ok.example.com", "https://ok.example.com:8443/x", "http://ok.example.com/a?b=c#d",
	"10.1.0.5", "a.example.com:443", "[2001:db8::1]:8443", "ok.example.com/login",
	"OK.Example.COM.", "https://[::ffff:10.1.0.5]/",
	"ok.example.com:1@evil.com", "ok.example.com@evil.com", "ok.example.com:443@10.9.9.9/admin",
	"https://ok.example.com@evil.com/", "https://u:p@ok.example.com/", "http://ok.example.com\\@evil.com/",
	"http://evil.com:abc/", "ok.example.com\fevil.com", "ok.example.com#@evil.com", "ok.example.com?@evil.com",
	"ok.example.com/@evil.com", "http://0x7f.1/", "http://2130706433/", "ok.example.com:/x", "10.1.0.5%eth0",
	"https://ok.example.com%2f@evil.com/", "ok.example.com%40evil.com",
}

// canonico riduce l'host letto dal plugin come BersaglioDi.
func canonico(h string) string {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// Il caso 1 della review: per ogni valore che la policy accetta, l'host a
// cui http-headers si collega (NormalizzaURL) è quello che la policy ha
// confrontato con gli ambiti. Con plugincontract.HostOf non era così:
// "ok.example.com:1@evil.com" era ok.example.com per la policy ed evil.com
// per il plugin.
func TestStessoHostDellaPolicy(t *testing.T) {
	for _, v := range valoriDaConfrontare {
		h, rete, ok := policy.BersaglioDi(v, policy.TipoURL)
		if !ok {
			continue
		}
		u, err := NormalizzaURL(v)
		if err != nil {
			continue
		}
		if rete || canonico(u.Hostname()) != h {
			t.Errorf("%q: la policy controlla %q (rete %v), il plugin si collega a %q", v, h, rete, u.Hostname())
		}
	}
	for _, v := range []string{"ok.example.com:1@evil.com", "ok.example.com@evil.com"} {
		if _, _, ok := policy.BersaglioDi(v, policy.TipoURL); ok {
			t.Errorf("%q: atteso ambiguo", v)
		}
	}
}
