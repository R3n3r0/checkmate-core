package evidencepack

import (
	"strings"

	"github.com/go-pdf/fpdf"

	"go-va-continous-scanner/plugins/pdffont"
)

// Il PDF di sintesi usa il font di services/report (Noto Sans, OFL 1.1,
// plugins/pdffont): una pagina di riepilogo e la tabella dei controlli. I
// dettagli stanno nei CSV, di cui il PDF riporta gli SHA-256.
const (
	margine      = 15.0
	margineSotto = 18.0
	// maxRighePDF è il tetto delle righe della tabella dei controlli: il
	// catalogo più grande ne ha poco più di 20, l'ingresso ne può aggiungere.
	maxRighePDF = 200
)

type pdfSintesi struct {
	pdf   *fpdf.Fpdf
	largh float64
}

// testoPDF adatta il testo al font: fuori dal piano di base diventa "?".
func testoPDF(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 0xFFFF {
			return '?'
		}
		return r
	}, s)
}

func (p *pdfSintesi) font(stile string, dim float64, grigio bool) {
	p.pdf.SetFont(pdffont.Famiglia, stile, dim)
	if grigio {
		p.pdf.SetTextColor(100, 106, 115)
	} else {
		p.pdf.SetTextColor(33, 37, 41)
	}
}

func (p *pdfSintesi) para(testo string, h float64) {
	p.pdf.SetX(margine)
	p.pdf.MultiCell(p.largh, h, testoPDF(testo), "", "L", false)
}

func (p *pdfSintesi) titolo(testo string) {
	p.pdf.Ln(3)
	p.font("B", 13, false)
	p.para(testo, 7)
	y := p.pdf.GetY()
	p.pdf.SetDrawColor(210, 214, 220)
	p.pdf.Line(margine, y, margine+p.largh, y)
	p.pdf.Ln(2)
}

// adatta taglia s perché stia in una cella larga w.
func (p *pdfSintesi) adatta(s string, w float64) string {
	s = testoPDF(s)
	lim := w - 2*p.pdf.GetCellMargin()
	if p.pdf.GetStringWidth(s) <= lim {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && p.pdf.GetStringWidth(string(r)+"…") > lim {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

func (p *pdfSintesi) riga(celle []string, larghezze []float64, grassetto bool) {
	_, ph := p.pdf.GetPageSize()
	if p.pdf.GetY()+6 > ph-margineSotto {
		p.pdf.AddPage()
	}
	stile := ""
	if grassetto {
		stile = "B"
	}
	p.font(stile, 8, false)
	p.pdf.SetX(margine)
	for i, c := range celle {
		p.pdf.CellFormat(larghezze[i], 5.5, p.adatta(c, larghezze[i]), "B", 0, "L", false, 0, "")
	}
	p.pdf.Ln(-1)
}
