package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func TestHTMLEscapesAndIsSelfContained(t *testing.T) {
	d := sample()
	d.Findings[0].Title = `<script>alert(1)</script>`
	d.Findings[0].Detail = `"><img src=x onerror=alert(1)>`
	d.Findings[0].References = []string{`javascript:alert(1)`}
	d.Findings[1].Asset = `</style><script>x</script>`
	var buf bytes.Buffer
	if err := WriteHTML(&buf, Build(d, `<b>titolo</b>`)); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, bad := range []string{"<script", "<img", "<b>titolo"} {
		if strings.Contains(s, bad) {
			t.Fatalf("l'HTML contiene %q non escapato", bad)
		}
	}
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "OpenSSH", "Telnet esposto", "Banner verboso", "nmap-scan@subprocess", "nodo non più presente"} {
		if !strings.Contains(s, want) {
			t.Fatalf("manca %q", want)
		}
	}
	for _, ext := range []string{"http://", " src=\"", "href=", "@import", "url("} {
		if strings.Contains(s, ext) {
			t.Fatalf("risorsa esterna o link: %q", ext)
		}
	}
	// La CSP ammette lo stile per hash: deve combaciare con il contenuto
	// effettivo dell'elemento <style>.
	m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("manca lo stile")
	}
	sum := sha256.Sum256([]byte(m[1]))
	if !strings.Contains(HTMLContentSecurityPolicy, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Fatal("l'hash dello stile nella CSP non combacia")
	}
	if !strings.Contains(HTMLContentSecurityPolicy, "script-src 'none'") || strings.Contains(HTMLContentSecurityPolicy, "unsafe-inline") {
		t.Fatalf("CSP: %s", HTMLContentSecurityPolicy)
	}
	if strings.Contains(s, " style=") {
		t.Fatal("attributi style bloccati dalla CSP")
	}
}

func TestHTMLTruncationNote(t *testing.T) {
	d := sample()
	d.Total = 9000
	var buf bytes.Buffer
	if err := WriteHTML(&buf, Build(d, "")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Report troncato: sono mostrati i 3 finding più gravi su 9000") {
		t.Fatal("manca l'avviso di troncamento")
	}
}
