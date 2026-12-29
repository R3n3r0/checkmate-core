package policy

import "testing"

func TestOpzioni(t *testing.T) {
	if _, err := ParseModello("*", Opzioni{}); err == nil {
		t.Error("senza Tutti, * è un errore")
	}
	if m, err := ParseModello("*", Opzioni{Rigoroso: true, Tutti: true}); err != nil || !m.Corrisponde("x.example") || m.Corrisponde("169.254.169.254") {
		t.Errorf("* rigoroso: %v %v", m, err)
	}
	if _, err := ParseModello("10.0.0.0/8", Opzioni{MinBitsV4: 16}); err == nil {
		t.Error("MinBitsV4 vale anche senza Rigoroso")
	}
	if m, err := ParseModello("0.0.0.0/0", OpzioniSegreti); err != nil || !m.Corrisponde("8.8.8.8") {
		t.Errorf("i legami dei segreti ammettono qualunque rete: %v %v", m, err)
	}
}

func TestNormalizzaHost(t *testing.T) {
	for in, want := range map[string]string{
		"Registry.Example.com.":                   "registry.example.com",
		"registry.example.com:5000":               "registry.example.com",
		"https://user@registry.example.com:443/x": "registry.example.com",
		"[::1]:443":              "::1",
		"[::ffff:10.1.2.3]:5986": "::ffff:10.1.2.3",
		" http://h?x=1 ":         "h",
		"":                       "",
	} {
		if got := NormalizzaHost(in); got != want {
			t.Errorf("NormalizzaHost(%q) = %q, atteso %q", in, got, want)
		}
	}
}
