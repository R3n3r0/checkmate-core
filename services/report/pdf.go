package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-pdf/fpdf"

	"go-va-continous-scanner/plugins/pdffont"
)

// Il font è Noto Sans, incorporato in plugins/pdffont (SIL Open Font
// License 1.1, vedi plugins/pdffont/fonts/OFL.txt), lo stesso dei PDF dei
// plugin: copre latino, greco e cirillico.
const (
	fontFamily = pdffont.Famiglia
	pageMargin = 15.0
	// pageBottom è il margine sotto, che lascia spazio al numero di pagina.
	pageBottom = 18.0
)

type rgb struct{ r, g, b int }

// severityColor sono i colori delle gravità: sfondo del badge e colore del
// testo sopra.
var severityColor = map[string][2]rgb{
	"critical": {{127, 29, 29}, {255, 255, 255}},
	"high":     {{220, 38, 38}, {255, 255, 255}},
	"medium":   {{234, 88, 12}, {255, 255, 255}},
	"low":      {{234, 179, 8}, {33, 33, 33}},
	"info":     {{37, 99, 235}, {255, 255, 255}},
}

var (
	colText  = rgb{33, 37, 41}
	colMuted = rgb{100, 106, 115}
	colLine  = rgb{210, 214, 220}
	colPanel = rgb{243, 244, 246}
	colWarn  = rgb{180, 83, 9}
)

type pdfWriter struct {
	pdf *fpdf.Fpdf
	r   *Report
	// width è la larghezza utile della pagina.
	width float64
}

// WritePDF scrive il report in PDF. Il documento è composto in memoria e
// scritto solo se è riuscito, così un errore non lascia un PDF a metà.
func WritePDF(w io.Writer, r *Report, generatedAt time.Time) error {
	pdf := fpdf.New("P", "mm", "A4", "")
	// Va chiamato prima di caricare i font: fpdf ne tiene conto nel subset.
	pdf.AliasNbPages("{nb}")
	pdffont.Registra(pdf)
	pdf.SetMargins(pageMargin, pageMargin, pageMargin)
	pdf.SetAutoPageBreak(true, pageBottom)
	pdf.SetTitle(pdfText(r.Title), true)
	pdf.SetCreator("checkmate", true)
	pdf.SetProducer("checkmate", true)
	if !generatedAt.IsZero() {
		pdf.SetCreationDate(generatedAt.UTC())
		pdf.SetModificationDate(generatedAt.UTC())
	}
	pw, _ := pdf.GetPageSize()
	p := &pdfWriter{pdf: pdf, r: r, width: pw - 2*pageMargin}

	footerTitle := pdfText(r.Title)
	if utf8.RuneCountInString(footerTitle) > 80 {
		footerTitle = string([]rune(footerTitle)[:79]) + "…"
	}
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		p.font("", 8, colMuted)
		pdf.CellFormat(p.width/2, 5, footerTitle, "", 0, "L", false, 0, "")
		pdf.CellFormat(p.width/2, 5, fmt.Sprintf("Pagina %d di {nb}", pdf.PageNo()), "", 0, "R", false, 0, "")
	})

	p.cover()
	p.summary()
	p.assets()
	p.findings()
	p.appendix()

	if err := pdf.Error(); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// pdfText adatta il testo al font: i caratteri fuori dal piano di base
// (emoji, ideogrammi rari) diventano "?", perché fpdf li codifica a 16 bit.
func pdfText(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 0xFFFF {
			return '?'
		}
		return r
	}, s)
}

func (p *pdfWriter) font(style string, size float64, c rgb) {
	p.pdf.SetFont(fontFamily, style, size)
	p.pdf.SetTextColor(c.r, c.g, c.b)
}

// fit taglia s perché stia in una cella larga w, con "…" in fondo.
func (p *pdfWriter) fit(s string, w float64) string {
	s = pdfText(s)
	max := w - 2*p.pdf.GetCellMargin()
	if p.pdf.GetStringWidth(s) <= max {
		return s
	}
	r := []rune(s)
	lo, hi := 0, len(r)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if p.pdf.GetStringWidth(string(r[:mid])+"…") <= max {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(r[:lo]) + "…"
}

// para scrive un paragrafo a tutta larghezza.
func (p *pdfWriter) para(text string, h float64) {
	p.pdf.SetX(pageMargin)
	p.pdf.MultiCell(p.width, h, pdfText(text), "", "L", false)
}

func (p *pdfWriter) heading(text string) {
	p.pdf.Ln(2)
	p.font("B", 14, colText)
	p.para(text, 7)
	y := p.pdf.GetY()
	p.pdf.SetDrawColor(colLine.r, colLine.g, colLine.b)
	p.pdf.Line(pageMargin, y, pageMargin+p.width, y)
	p.pdf.Ln(3)
}

// ensure va a pagina nuova se mancano h millimetri.
func (p *pdfWriter) ensure(h float64) {
	_, ph := p.pdf.GetPageSize()
	if p.pdf.GetY()+h > ph-pageBottom {
		p.pdf.AddPage()
	}
}

// badge disegna la gravità come cella colorata.
func (p *pdfWriter) badge(sev, label string, w, h float64) {
	c, ok := severityColor[sev]
	if !ok {
		c = [2]rgb{colMuted, {255, 255, 255}}
	}
	p.pdf.SetFillColor(c[0].r, c[0].g, c[0].b)
	p.font("B", 8, c[1])
	p.pdf.CellFormat(w, h, p.fit(label, w), "", 0, "C", true, 0, "")
}

func (p *pdfWriter) note(text string) {
	if text == "" {
		return
	}
	p.pdf.SetFillColor(254, 243, 199)
	p.font("B", 9, colWarn)
	p.pdf.SetX(pageMargin)
	p.pdf.MultiCell(p.width, 5, pdfText(text), "", "L", true)
	p.pdf.Ln(2)
}
