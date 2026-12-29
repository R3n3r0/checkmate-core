package main

import (
	"testing"
)

func TestParseCPE(t *testing.T) {
	casi := map[string]string{
		"cpe:/a:openbsd:openssh:8.2p1":                 "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*",
		"cpe:/a:apache:http_server:2.4.41":             "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*",
		"cpe:/o:linux:linux_kernel":                    "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
		"cpe:/a:foo:bar%2bbaz:1.0:-":                   "cpe:2.3:a:foo:bar\\+baz:1.0:-:*:*:*:*:*:*",
		"cpe:/a:hp:insight:7.4::~~online~win2003~x64~": "cpe:2.3:a:hp:insight:7.4:*:*:*:online:win2003:x64:*",
		"cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*": "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*",
		"CPE:/A:Microsoft:IIS:10.0":                    "cpe:2.3:a:microsoft:iis:10.0:*:*:*:*:*:*:*",
		"cpe:2.3:a:vendor:prod\\:uct:1:*:*:*:*:*:*:*":  "cpe:2.3:a:vendor:prod\\:uct:1:*:*:*:*:*:*:*",
	}
	for in, atteso := range casi {
		c, err := ParseCPE(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if c.String() != atteso {
			t.Errorf("%s: ottenuto %s, atteso %s", in, c.String(), atteso)
		}
	}
	for _, in := range []string{"", "openssh 8.2", "cpe:/x:a:b:1", "cpe:/a::openssh:1", "cpe:2.3:a:b", "cpe:/a:a:b:1 2", "cpe:/a:a:b:1:2:3:4:5", "cpe:2.3:a:a:b:1&x=y:*:*:*:*:*:*:*"} {
		if _, err := ParseCPE(in); err == nil {
			t.Errorf("%q: doveva essere rifiutato", in)
		}
	}
}

func TestNormalizzaOpenSSH(t *testing.T) {
	c, _ := ParseCPE("cpe:/a:openbsd:openssh:8.2p1")
	if got := c.Normalizza().String(); got != "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*" {
		t.Fatalf("normalizzazione: %s", got)
	}
	c, _ = ParseCPE("cpe:/a:apache:http_server:2.4.41")
	if c.Normalizza() != c {
		t.Fatal("solo OpenSSH va toccato")
	}
}
