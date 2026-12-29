package findings

import (
	"strings"
	"testing"
)

func TestHostOf(t *testing.T) {
	cases := []struct{ asset, want string }{
		// URL.
		{"http://127.0.0.1:18765", "127.0.0.1"},
		{"http://127.0.0.1:18765/", "127.0.0.1"},
		{"https://Example.COM/login?x=1#frag", "example.com"},
		{"https://user:pass@example.com:8443/", "example.com"},
		{"https://example.com./", "example.com"},
		{"http://[::1]:8080/x", "::1"},
		{"http://[2001:DB8::0:1]/", "2001:db8::1"},
		{"ftp://files.example.org", "files.example.org"},
		{"HTTP://WWW.Example.org", "www.example.org"},
		{"file:///etc/passwd", ""},
		{"http://", ""},
		{"http://%zz", ""},
		// host:porta.
		{"10.0.0.1:22", "10.0.0.1"},
		{"example.com:8443", "example.com"},
		{"[::1]:22", "::1"},
		{"[fe80::1%eth0]:22", "fe80::1%eth0"},
		// IP.
		{"127.0.0.1", "127.0.0.1"},
		{" 10.0.0.1 ", "10.0.0.1"},
		{"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[::1]", "::1"},
		{"fe80::1%eth0", "fe80::1%eth0"},
		// Reti.
		{"10.0.0.7/24", "10.0.0.0/24"},
		{"2001:db8::1/64", "2001:db8::/64"},
		// Hostname e domini.
		{"localhost", "localhost"},
		{"MacBook-Pro", "macbook-pro"},
		{"Example.COM.", "example.com"},
		{"mail.example.com", "mail.example.com"},
		{"_dmarc.example.com", "_dmarc.example.com"},
		{"example.com/login", "example.com"},
		{"bücher.example", "bücher.example"},
		// Non host.
		{"", ""},
		{"   ", ""},
		{"workflow", ""},
		{"WORKFLOW", ""},
		{"CVE-2024-6387", ""},
		{"cve-2021-44228", ""},
		{"GHSA-abcd-1234-efgh", ""},
		{"OpenSSL 3.0", ""},
		{"-", ""},
		{"-bad.example", ""},
		{"a..b", ""},
		{"=HYPERLINK(\"http://x\")", ""},
		{strings.Repeat("a", 64) + ".com", ""},
	}
	for _, c := range cases {
		if got := HostOf(c.asset); got != c.want {
			t.Errorf("HostOf(%q) = %q, atteso %q", c.asset, got, c.want)
		}
	}
	if HostOf(NoHost) != "" {
		t.Fatal("il valore NoHost non deve mai essere un host")
	}
}
