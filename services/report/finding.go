package report

import "fmt"

func (p *pdfWriter) findings() {
	pdf := p.pdf
	pdf.AddPage()
	p.heading("Finding per host")
	p.note(p.r.TruncationNote())
	if len(p.r.Groups) == 0 {
		p.font("", 10, colMuted)
		p.para("Nessun finding con questi filtri.", 6)
		return
	}
	for _, g := range p.r.Groups {
		p.ensure(30)
		pdf.Ln(2)
		pdf.SetFillColor(colPanel.r, colPanel.g, colPanel.b)
		p.font("B", 12, colText)
		pdf.SetX(pageMargin)
		pdf.MultiCell(p.width, 8, pdfText(fmt.Sprintf("%s  (%d)", g.Asset, len(g.Findings))), "", "L", true)
		if g.HasMeta() {
			p.font("", 8.5, colMuted)
			p.para(fmt.Sprintf("Proprietario: %s   ·   Criticità: %s   ·   Tag: %s", g.Owner, g.Criticality, g.Tags), 4.5)
		}
		pdf.Ln(1)
		for _, it := range g.Findings {
			p.item(it)
		}
	}
}

func (p *pdfWriter) item(it Item) {
	pdf := p.pdf
	p.ensure(22)
	pdf.SetX(pageMargin)
	y := pdf.GetY()
	p.badge(it.Severity, it.SeverityLabel, 22, 5.5)
	pdf.SetXY(pageMargin+25, y)
	p.font("B", 10, colText)
	pdf.MultiCell(p.width-25, 5.5, pdfText(it.Title), "", "L", false)

	p.font("", 8.5, colMuted)
	meta := fmt.Sprintf("Asset: %s\nTipo: %s   ·   Chiave: %s   ·   Porta: %s   ·   Stato: %s\nPrima rilevazione: %s   ·   Ultima: %s",
		it.Asset, it.Kind, it.Key, it.Port, it.Status, it.FirstSeen, it.LastSeen)
	if it.Triage != "" {
		meta += "\nTriage: " + it.Triage
	}
	p.para(meta, 4.5)

	if it.Detail != "" {
		pdf.Ln(1)
		p.font("", 9.5, colText)
		p.para(it.Detail, 5)
	}
	if len(it.References) > 0 {
		pdf.Ln(1)
		p.font("B", 8.5, colText)
		p.para("Riferimenti", 4.5)
		p.font("", 8.5, rgb{29, 78, 216})
		for _, ref := range it.References {
			p.para("• "+ref, 4.5)
		}
	}
	if it.Evidence != "" {
		pdf.Ln(1)
		p.font("B", 8.5, colText)
		label := "Evidence"
		if it.EvidenceTruncated {
			label += fmt.Sprintf(" (troncata a %d byte)", MaxEvidenceBytes)
		}
		p.para(label, 4.5)
		pdf.SetFillColor(colPanel.r, colPanel.g, colPanel.b)
		p.font("", 7.5, colText)
		pdf.SetX(pageMargin)
		pdf.MultiCell(p.width, 3.8, pdfText(it.Evidence), "", "L", true)
	}
	pdf.Ln(2)
	pdf.SetDrawColor(colLine.r, colLine.g, colLine.b)
	y = pdf.GetY()
	pdf.Line(pageMargin, y, pageMargin+p.width, y)
	pdf.Ln(3)
}

func (p *pdfWriter) appendix() {
	pdf := p.pdf
	pdf.AddPage()
	p.heading("Appendice — Metodologia")
	p.font("", 9.5, colText)
	p.para(Methodology, 5)
	pdf.Ln(4)
	if len(p.r.Sources) == 0 {
		p.font("", 10, colMuted)
		p.para("Nessun workflow ha prodotto finding con questi filtri.", 6)
		return
	}
	wWf, wNode, wN := 50.0, 45.0, 20.0
	wPlugin := p.width - wWf - wNode - wN
	header := func() {
		pdf.SetX(pageMargin)
		pdf.SetFillColor(colPanel.r, colPanel.g, colPanel.b)
		p.font("B", 9, colText)
		pdf.CellFormat(wWf, 7, "Workflow", "", 0, "L", true, 0, "")
		pdf.CellFormat(wNode, 7, "Nodo", "", 0, "L", true, 0, "")
		pdf.CellFormat(wPlugin, 7, "Plugin", "", 0, "L", true, 0, "")
		pdf.CellFormat(wN, 7, "Finding", "", 1, "R", true, 0, "")
	}
	header()
	pdf.SetDrawColor(colLine.r, colLine.g, colLine.b)
	for _, s := range p.r.Sources {
		_, ph := pdf.GetPageSize()
		if pdf.GetY()+6.5 > ph-pageBottom {
			pdf.AddPage()
			header()
		}
		pdf.SetX(pageMargin)
		p.font("", 8.5, colText)
		pdf.CellFormat(wWf, 6.5, p.fit(s.Workflow, wWf), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wNode, 6.5, p.fit(s.Node, wNode), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wPlugin, 6.5, p.fit(s.Plugin, wPlugin), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wN, 6.5, fmt.Sprintf("%d", s.Findings), "B", 1, "R", false, 0, "")
	}
}
