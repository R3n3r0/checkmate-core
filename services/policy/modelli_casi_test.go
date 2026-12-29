package policy

import "testing"

func TestCorrispondeComePrima(t *testing.T) {
	for _, m := range modelliDiProva {
		for _, h := range hostDiProva {
			if got, want := Corrisponde(m, h), vecchioCorrisponde(m, h); got != want {
				t.Errorf("Corrisponde(%q, %q) = %v, prima %v", m, h, got, want)
			}
		}
	}
}

// I casi di TestLegatoIn di plugins/segreti, sul modello.
func TestCorrispondeCasiSegreti(t *testing.T) {
	casi := []struct {
		modello, host string
		ok            bool
	}{
		{"registry.example.com", "registry.example.com:5000", true},
		{"registry.example.com", "https://user@registry.example.com:443/x", true},
		{"registry.example.com", "registry.example.com.evil.net", false},
		{"*.corp.example.com", "web1.corp.example.com", true},
		{"*.corp.example.com", "corp.example.com", false},
		{"*.corp.example.com", "xcorp.example.com", false},
		{"10.0.0.0/8", "10.1.2.3", true},
		{"10.0.0.0/8", "[::ffff:10.1.2.3]:5986", true},
		{"10.0.0.0/8", "dc1.corp.example.com", false},
		{"Jira.Example.com.", "jira.example.com", true},
		{"*", "dovunque.example", true},
		{"*", "", false},
		{"", "x", false},
		{"10.0.0.0/x", "10.0.0.1", false},
		// Senza Rigoroso un indirizzo è un nome: conta il testo.
		{"2001:db8:0::5", "2001:db8::5", false},
		{"::ffff:10.1.2.3", "10.1.2.3", false},
	}
	for _, c := range casi {
		if got := Corrisponde(c.modello, NormalizzaHost(c.host)); got != c.ok {
			t.Errorf("Corrisponde(%q, %q) = %v, atteso %v", c.modello, c.host, got, c.ok)
		}
	}
}
