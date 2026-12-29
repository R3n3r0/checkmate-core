package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseModelloComePerimetro(t *testing.T) {
	reti := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/28"), netip.MustParsePrefix("198.51.100.0/16"),
		netip.MustParsePrefix("203.0.113.10/32"), netip.MustParsePrefix("2001:db8::/124"),
		netip.MustParsePrefix("::ffff:203.0.113.10/128"), netip.MustParsePrefix("10.0.0.0/8"),
	}
	for _, s := range modelliDiProva {
		vecchia, errPrima := vecchiaParseVoce(s)
		m, err := ParseModello(s, OpzioniPerimetro)
		if strings.TrimSpace(s) == "" {
			// ParsePerimetro salta le voci vuote prima di leggerle.
			if err == nil {
				t.Errorf("ParseModello(%q): atteso un errore", s)
			}
			continue
		}
		if (err == nil) != (errPrima == nil) {
			t.Errorf("ParseModello(%q): errore %v, prima %v", s, err, errPrima)
			continue
		}
		if err != nil {
			if "targets: "+err.Error() != errPrima.Error() {
				t.Errorf("ParseModello(%q): errore %q, prima %q", s, err, errPrima)
			}
			continue
		}
		if m.String() != vecchia.norm {
			t.Errorf("ParseModello(%q).String() = %q, prima %q", s, m, vecchia.norm)
		}
		for _, h := range hostDiProva {
			if got, want := m.Corrisponde(h), vecchia.ammetteHost(h); got != want {
				t.Errorf("%q.Corrisponde(%q) = %v, prima %v", s, h, got, want)
			}
		}
		for _, r := range reti {
			r = r.Masked()
			if got, want := m.CorrispondeRete(r), vecchia.ammetteRete(r); got != want {
				t.Errorf("%q.CorrispondeRete(%s) = %v, prima %v", s, r, got, want)
			}
		}
	}
}

// I casi di TestPerimetro di services/agent, con gli host come li dà
// estraiDestinazione.
func TestCasiPerimetro(t *testing.T) {
	var perimetro []Modello
	for _, v := range []string{"example.com", "*.svc.example.com", "203.0.113.10", "198.51.100.0/24", "2001:db8::/120"} {
		m, err := ParseModello(v, OpzioniPerimetro)
		if err != nil {
			t.Fatalf("ParseModello(%q): %v", v, err)
		}
		perimetro = append(perimetro, m)
	}
	ammette := func(h string) bool {
		for _, m := range perimetro {
			if m.Corrisponde(h) {
				return true
			}
		}
		return false
	}
	for _, h := range []string{"example.com", "api.svc.example.com", "203.0.113.10", "198.51.100.7", "2001:db8::5", "2001:db8::ff"} {
		if !ammette(h) {
			t.Errorf("dovrebbe essere ammesso: %s", h)
		}
	}
	for _, h := range []string{"www.example.com", "example.org", "evil.com", "example.com.evil.com", "svc.example.com", "169.254.169.254", "203.0.113.11", "10.0.0.1", "2001:db8::1:0", "localhost", "::1"} {
		if ammette(h) {
			t.Errorf("dovrebbe essere rifiutato: %s", h)
		}
	}
	rete := netip.MustParsePrefix("198.51.100.0/28")
	if !perimetro[3].CorrispondeRete(rete) || perimetro[3].CorrispondeRete(netip.MustParsePrefix("198.51.100.0/16")) {
		t.Error("una rete sta nel perimetro solo se una sua rete la contiene")
	}
	for _, v := range []string{"0.0.0.0/0", "10.0.0.0/8", "169.254.169.254", "169.254.0.0/16", "fe80::1", "*.com", "exa mple.com", "http://x", "*"} {
		if _, err := ParseModello(v, OpzioniPerimetro); err == nil {
			t.Errorf("voce di perimetro non valida: %s", v)
		}
	}
}
