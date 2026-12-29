package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"go-va-continous-scanner/services/findings"
)

func TestPDF(t *testing.T) {
	var buf bytes.Buffer
	if err := WritePDF(&buf, Build(sample(), "Report trimestrale"), now); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		t.Fatalf("non è un PDF: %q", b[:min(len(b), 20)])
	}
	pages := regexp.MustCompile(`/Type /Page\b`).FindAll(b, -1)
	// Copertina, sintesi (con la tabella degli asset), finding, appendice.
	if len(pages) < 4 {
		t.Fatalf("pagine: %d", len(pages))
	}
	if !bytes.Contains(b, []byte("%%EOF")) {
		t.Fatal("PDF incompleto")
	}
}

// Testo accentato, greco, cirillico, CJK, arabo, emoji, caratteri di
// controllo e UTF-8 non valido: il PDF si compone comunque.
func TestPDFUnicode(t *testing.T) {
	d := sample()
	weird := "àèìòù ÄÖÜß ñ Ελληνικά Кириллица 漢字かな العربية 🔥💀 \x00\x07‮ \xff\xfe fine"
	d.Findings[0].Title = weird
	d.Findings[0].Detail = weird + "\n" + strings.Repeat("parolalunghissimasenzaspazi", 40)
	d.Findings[0].Evidence = map[string]any{"x": weird, "\U0001F600": "￿"}
	d.Findings[0].References = []string{"https://例え.jp/" + strings.Repeat("a", 400)}
	d.Findings[1].Asset = "host-ü-漢.example"
	d.Assets[1].Asset = "host-ü-漢.example"
	d.Sources[0].WorkflowName = weird
	var buf bytes.Buffer
	if err := WritePDF(&buf, Build(d, weird), now); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatal("non è un PDF")
	}
	var html bytes.Buffer
	if err := WriteHTML(&html, Build(d, weird)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html.String(), "Ελληνικά Кириллица 漢字かな") {
		t.Fatal("l'HTML deve conservare il testo non latino")
	}
}

func TestPDFEmpty(t *testing.T) {
	d := &findings.ReportData{GeneratedAt: now, BySeverity: map[string]int64{}}
	var buf bytes.Buffer
	if err := WritePDF(&buf, Build(d, ""), now); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatal("non è un PDF")
	}
}
