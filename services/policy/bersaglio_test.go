package policy

import "testing"

// I valori legittimi si riducono all'host, all'indirizzo o alla rete che
// indicano.
func TestBersaglioDiLegittimi(t *testing.T) {
	casi := []struct {
		v, tipo, host string
		rete          bool
	}{
		{"ok.example.com", "", "ok.example.com", false},
		{"  OK.Example.com. ", "host", "ok.example.com", false},
		{"https://ok.example.com:8443/x", "url", "ok.example.com", false},
		{"10.1.0.5", "", "10.1.0.5", false},
		{"10.1.0.0/28", "cidr", "10.1.0.0/28", true},
		{"10.1.0.7/24", "cidr", "10.1.0.0/24", true},
		{"[2001:db8::1]:22", "hostport", "2001:db8::1", false},
		{"2001:DB8::0:1", "", "2001:db8::1", false},
		{"[::ffff:10.1.0.5]:22", "", "10.1.0.5", false},
		{"::ffff:10.1.0.0/120", "cidr", "10.1.0.0/24", true},
		{"ldaps://dc.example.com", "", "dc.example.com", false},
		{"a.example.com:443", "hostport", "a.example.com", false},
		{"ok.example.com/login?x=1", "url", "ok.example.com", false},
		{"ok.example.com/a%20b", "url", "ok.example.com", false},
		{"http://[2001:db8::1]:8080/x", "url", "2001:db8::1", false},
		{"ssh://10.1.0.5:2222", "", "10.1.0.5", false},
		{"mailto:chi@a.example.com", "", "a.example.com", false},
		{"localhost:8080", "", "localhost", false},
		{"_ldap._tcp.example.com", "domain", "_ldap._tcp.example.com", false},
		{"registry.example.com", "registry", "registry.example.com", false},
		{"https://registry-1.docker.io/v2/", "registry", "registry-1.docker.io", false},
		{"nginx", "image", "docker.io", false},
		{"nginx:1.27-alpine", "image", "docker.io", false},
		{"library/nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "image", "docker.io", false},
		{"ghcr.io/acme/app:v1", "image", "ghcr.io", false},
		{"registry.example.com:5000/team/app:1.0", "image", "registry.example.com", false},
		{"localhost/app", "image", "localhost", false},
		{"x.example.com", "tipo-nuovo", "x.example.com", false},
	}
	for _, c := range casi {
		h, rete, ok := BersaglioDi(c.v, c.tipo)
		if !ok || h != c.host || rete != c.rete {
			t.Errorf("BersaglioDi(%q, %q) = %q, %v, %v; atteso %q, %v", c.v, c.tipo, h, rete, ok, c.host, c.rete)
		}
	}
	// Vuoti ed email: nessun bersaglio, ma non ambigui.
	for _, c := range [][2]string{{"", "host"}, {"   ", ""}, {"chi@evil.com", "email"}, {"evil.com", "EMAIL"}} {
		if h, _, ok := BersaglioDi(c[0], c[1]); !ok || h != "" {
			t.Errorf("BersaglioDi(%q, %q) = %q, %v; atteso nessun bersaglio", c[0], c[1], h, ok)
		}
	}
}

// I valori che due letture riducono a host diversi, o che la policy non sa
// ridurre a un host solo, sono ambigui. Sono i casi della review del passo
// 6: oggi plugincontract.HostOf ne legge alcuni come un host dentro
// l'ambito, o li scarta in silenzio.
func TestBersaglioDiAmbigui(t *testing.T) {
	for _, c := range []struct{ v, tipo string }{
		// 1: policy e plugin web leggono host diversi.
		{"ok.example.com:1@evil.com", ""},
		{"ok.example.com@evil.com", ""},
		{"ok.example.com:443@10.9.9.9/admin", "url"},
		{"https://ok.example.com@evil.com/", "url"},
		{"https://user:pw@ok.example.com/", "url"},
		{"chi@ok.example.com", ""},
		// 2: valori che HostOf scarta.
		{"10.0.0.*", ""},
		{"*.example.com", ""},
		{"a.com|b.com", ""},
		{"ok.example.com\fevil.com", ""},
		{"ok.example.com\x00", ""},
		{"http://ok.example.com\\@evil.com/", "url"},
		{"http://evil.com:abc/", "url"},
		{"http://ok.example.com:/", "url"},
		{"ok.example.com:0", ""},
		{"ok.example.com:65536", ""},
		{"ok.example.com:+443", ""},
		{"10.1.0.5%eth0", ""},
		{"fe80::1%eth0", ""},
		{"[fe80::1%25eth0]:22", ""},
		{"http://[fe80::1%25eth0]/", "url"},
		{"workflow", ""},
		{"intranet:8080", ""},
		{"ok.example.com。evil.com", ""},
		{"bücher.example", ""},
		{"-iL", ""},
		{"file:///etc/passwd", "url"},
		{"gopher://ok.example.com/", "url"},
		{"mailto:evil.com", ""},
		// 3: nome/N, e reti che non si leggono.
		{"ok.example.com/16", ""},
		{"ok.example.com/24/x", ""},
		{"10.1.0.0/33", "cidr"},
		// IP in forme non canoniche.
		{"2130706433", ""},
		{"0x7f.1", ""},
		{"0x7f000001", ""},
		{"10.1.5", ""},
		{"010.001.000.005", ""},
		{"10.1.0.5.", ""},
		{"a.0x7f", ""},
		{"[10.1.0.5]:22", ""},
		{"2001:db8::1/x", ""},
		// Immagini.
		{"docker://ghcr.io/x", "image"},
		{"/tmp/img.tar", "image"},
		{"Nginx", "image"},
		{"evil.com:abc/x", "image"},
		{"a@b", "image"},
	} {
		if h, rete, ok := BersaglioDi(c.v, c.tipo); ok {
			t.Errorf("BersaglioDi(%q, %q) = %q, %v: atteso ambiguo", c.v, c.tipo, h, rete)
		}
	}
}

// Un valore che BersaglioDi ammette, riletto come la URL di un plugin web
// (https:// davanti) e ridotto di nuovo, dà lo stesso host: la proprietà
// che manca a HostOf.
func TestBersaglioDiStabile(t *testing.T) {
	for _, v := range []string{"ok.example.com", "a.example.com:443", "ok.example.com/x", "[2001:db8::1]:22", "10.1.0.5:80"} {
		h, _, ok := BersaglioDi(v, "")
		if !ok {
			t.Fatalf("%q ambiguo", v)
		}
		if h2, _, ok := BersaglioDi("https://"+v, "url"); !ok || h2 != h {
			t.Errorf("%q: %q, letto come URL %q (%v)", v, h, h2, ok)
		}
	}
}
