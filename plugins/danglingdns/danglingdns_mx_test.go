package main

import (
	"go-va-continous-scanner/plugincontract"
	"testing"

	"github.com/miekg/dns"
)

func TestMX(t *testing.T) {
	a := installa(t, map[string]string{
		"expired-mail.com": `{"objectClassName":"domain","ldhName":"expired-mail.com","status":["redemption period"],"events":[{"eventAction":"expiration","eventDate":"2026-01-01T00:00:00Z"}]}`,
	})
	d := a.dns
	d.r("example.com", "MX", 0,
		"example.com MX 10 mail.expired-mail.com.",
		"example.com MX 20 mx.example.com.",
		"example.com MX 30 gone.example.com.",
		"example.com MX 40 mail.free-mail.net.")
	d.r("expired-mail.com", "NS", dns.RcodeNameError)
	d.r("free-mail.net", "NS", dns.RcodeNameError)
	d.r("mx.example.com", "A", 0, "mx.example.com A 198.51.100.25")
	d.r("gone.example.com", "A", dns.RcodeNameError)
	d.r("nomail.example.com", "MX", 0, "nomail.example.com MX 0 .")
	fs := perChiave(t, esegui(t, map[string]any{"checks": []string{"mx"}}, map[string]any{"hosts": []any{"example.com", "nomail.example.com"}}))
	attese := map[string]string{
		"example.com mx/mail.expired-mail.com": "medium",
		"example.com mx/mail.free-mail.net":    "medium",
		"example.com mx/gone.example.com":      "low",
	}
	if len(fs) != len(attese) {
		t.Errorf("finding = %v", fs)
	}
	for k, sev := range attese {
		if f := fs[k]; f == nil || f["severity"] != sev {
			t.Errorf("%s = %v", k, f)
		}
	}
	ev := fs["example.com mx/mail.expired-mail.com"]["evidence"].(map[string]any)
	if ev["registration"] != regScaduto || ev["expires_at"] != "2026-01-01T00:00:00Z" {
		t.Errorf("evidence = %v", ev)
	}
	if a.rdap.visite != 2 {
		t.Errorf("richieste RDAP = %d, attese 2 (una per dominio)", a.rdap.visite)
	}
}

func TestSenzaRDAPValeIlDNS(t *testing.T) {
	a := installa(t, nil)
	// .io non e' nel bootstrap finto: il NXDOMAIN del DNS basta.
	a.dns.r("example.com", "MX", 0, "example.com MX 10 mx.libero.io.")
	a.dns.r("libero.io", "NS", dns.RcodeNameError)
	fs := perChiave(t, esegui(t, map[string]any{"checks": []string{"mx"}}, map[string]any{"hosts": "example.com"}))
	f := fs["example.com mx/mx.libero.io"]
	if f == nil || f["evidence"].(map[string]any)["confirmed_by"] != "dns" {
		t.Fatalf("finding = %v", fs)
	}
}

func TestMaxRDAP(t *testing.T) {
	a := installa(t, nil)
	a.dns.r("example.com", "MX", 0, "example.com MX 10 a.uno.com.", "example.com MX 20 b.due.com.")
	a.dns.r("uno.com", "NS", dns.RcodeNameError)
	a.dns.r("due.com", "NS", dns.RcodeNameError)
	out := esegui(t, map[string]any{"checks": []string{"mx"}, "max_rdap": 1}, map[string]any{"hosts": "example.com"})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("oltre max_rdap l'uscita findings non deve esserci")
	}
}
