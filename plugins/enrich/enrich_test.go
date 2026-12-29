package enrich

import (
	"fmt"
	"net/netip"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestParseAsset(t *testing.T) {
	ok := map[string]string{
		"10.0.0.5":          "10.0.0.5",
		" 2001:DB8::1 ":     "2001:db8::1",
		"[2001:db8::1]:443": "2001:db8::1",
		"::ffff:192.0.2.1":  "192.0.2.1",
		"Example.COM.":      "example.com",
		"https://user:pw@www.example.com:8443/path?q=1": "www.example.com",
		"mail.example.com:25":                           "mail.example.com",
		"xn--bcher-kva.example":                         "xn--bcher-kva.example",
	}
	for in, atteso := range ok {
		a, valido := ParseAsset(in)
		if !valido || a.Nome != atteso {
			t.Errorf("%q: ottenuto %q (%v), atteso %q", in, a.Nome, valido, atteso)
		}
	}
	for _, in := range []string{"", "localhost", "fe80::1%eth0", "-x.example.com", "a..b", "10.0.0", "ex ample.com", "http://", "a_b.example.com"} {
		if _, valido := ParseAsset(in); valido {
			t.Errorf("%q: doveva essere rifiutato", in)
		}
	}
}

func TestCVEDi(t *testing.T) {
	casi := []struct {
		f  plugincontract.Finding
		id string
	}{
		{plugincontract.Finding{Kind: "cve", Key: "CVE-2024-6387"}, "CVE-2024-6387"},
		{plugincontract.Finding{Kind: "cve", Key: "cve-2024-6387"}, ""},
		{plugincontract.Finding{Kind: "cve", Key: "CVE-2024-6387 (9.8)"}, ""},
		{plugincontract.Finding{Kind: "package-vuln", Key: "Debian/openssl/CVE-2024-0727"}, "CVE-2024-0727"},
		{plugincontract.Finding{Kind: "package-vuln", Key: "PyPI/x/GHSA-xxxx-yyyy-zzzz"}, ""},
		{plugincontract.Finding{Kind: "open-port", Key: "CVE-2024-6387"}, ""},
		{plugincontract.Finding{Kind: "ssvc", Key: "CVE-2024-3400"}, "CVE-2024-3400"},
		{plugincontract.Finding{Kind: "scanner-vuln", Key: "nessus/97833", Evidence: map[string]any{"cves": []any{"CVE-2017-0144", "CVE-2017-0145"}}}, "CVE-2017-0144"},
		{plugincontract.Finding{Kind: "scanner-vuln", Key: "nessus/19506"}, ""},
		{plugincontract.Finding{Kind: "open-port", Key: "tcp/445", Evidence: map[string]any{"cves": []any{"CVE-2017-0144"}}}, ""},
	}
	for _, c := range casi {
		id, _ := CVEDi(c.f)
		if id != c.id {
			t.Errorf("%+v: %q, atteso %q", c.f, id, c.id)
		}
	}
}

func TestCVEsDi(t *testing.T) {
	tante := make([]string, MaxCVEPerFinding+10)
	for i := range tante {
		tante[i] = fmt.Sprintf("CVE-2024-%04d", 1000+i)
	}
	casi := []struct {
		f      plugincontract.Finding
		attese []string
	}{
		// La key prima, poi evidence.cves; doppioni e forme non canoniche tolti.
		{plugincontract.Finding{Kind: "ssvc", Key: "CVE-2024-3400", Evidence: map[string]any{"cves": []any{"CVE-2024-3400", "cve-2024-1", "CVE-2023-4966", 42.0, nil}}}, []string{"CVE-2024-3400", "CVE-2023-4966"}},
		// Slice tipizzata (runtime .so) e key non CVE.
		{plugincontract.Finding{Kind: "vendor-advisory", Key: "cisco/cisco-sa-20240424", Evidence: map[string]any{"cves": []string{"CVE-2024-20353", "CVE-2024-20359"}}}, []string{"CVE-2024-20353", "CVE-2024-20359"}},
		{plugincontract.Finding{Kind: "scanner-vuln", Key: "qualys/1", Evidence: map[string]any{"cves": "CVE-2024-1234"}}, nil},
		{plugincontract.Finding{Kind: "scanner-vuln", Key: "x/1", Evidence: map[string]any{"cves": toAny(tante)}}, tante[:MaxCVEPerFinding]},
		{plugincontract.Finding{Kind: "cve", Key: "CVE-2024-6387", Evidence: map[string]any{"cves": []any{"CVE-2024-0001"}}}, []string{"CVE-2024-6387"}},
	}
	for _, c := range casi {
		got := CVEsDi(c.f)
		if fmt.Sprint(got) != fmt.Sprint(c.attese) {
			t.Errorf("%s %s: %v, attese %v", c.f.Kind, c.f.Key, got, c.attese)
		}
	}
}

func toAny(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// TestPubblicoEscludeDocumentazione: gli indirizzi degli esempi e le reti
// riservate non partono verso le fonti esterne.
func TestPubblicoEscludeDocumentazione(t *testing.T) {
	for _, s := range []string{"192.0.2.10", "198.51.100.7", "203.0.113.1", "198.18.0.1", "240.0.0.1", "2001:db8::1", "10.0.0.1", "100.64.0.1"} {
		if Pubblico(netip.MustParseAddr(s)) {
			t.Errorf("%s non deve risultare pubblico", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !Pubblico(netip.MustParseAddr(s)) {
			t.Errorf("%s deve risultare pubblico", s)
		}
	}
}
