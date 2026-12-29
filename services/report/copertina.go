package report

import "fmt"

func (p *pdfWriter) cover() {
	pdf := p.pdf
	pdf.AddPage()
	pdf.SetY(60)
	p.font("", 10, colMuted)
	p.para("checkmate — vulnerability assessment continuo", 5)
	pdf.Ln(3)
	p.font("B", 24, colText)
	p.para(p.r.Title, 11)
	pdf.Ln(4)
	p.font("", 11, colText)
	p.para("Generato il "+p.r.GeneratedAt, 6)
	pdf.Ln(8)

	p.font("B", 11, colText)
	p.para("Filtri applicati", 6)
	pdf.Ln(1)
	for _, kv := range p.r.Filters {
		pdf.SetX(pageMargin)
		p.font("", 10, colMuted)
		pdf.CellFormat(40, 6, kv.Label, "", 0, "L", false, 0, "")
		p.font("", 10, colText)
		pdf.MultiCell(p.width-40, 6, pdfText(kv.Value), "", "L", false)
	}
	pdf.Ln(6)
	p.note(p.r.TruncationNote())
}

func (p *pdfWriter) summary() {
	pdf := p.pdf
	pdf.AddPage()
	p.heading("Sintesi")

	n := float64(len(p.r.Severities))
	gap := 3.0
	w := (p.width - gap*(n-1)) / n
	y := pdf.GetY()
	for i, s := range p.r.Severities {
		x := pageMargin + float64(i)*(w+gap)
		c := severityColor[s.Severity]
		pdf.SetFillColor(c[0].r, c[0].g, c[0].b)
		pdf.Rect(x, y, w, 20, "F")
		pdf.SetXY(x, y+2)
		p.font("B", 16, c[1])
		pdf.CellFormat(w, 9, fmt.Sprintf("%d", s.N), "", 2, "C", false, 0, "")
		p.font("", 8, c[1])
		pdf.CellFormat(w, 6, s.Label, "", 0, "C", false, 0, "")
	}
	pdf.SetXY(pageMargin, y+26)

	rows := []KV{
		{"Finding nel report", fmt.Sprintf("%d", p.r.Total)},
		{"Host coinvolti", fmt.Sprintf("%d", p.r.AssetsTotal)},
		{"Asset (endpoint) coinvolti", fmt.Sprintf("%d", p.r.EndpointsTotal)},
		{"Nuovi negli ultimi 7 giorni", fmt.Sprintf("%d", p.r.NewLastWeek)},
		{"Risolti negli ultimi 7 giorni", fmt.Sprintf("%d", p.r.ResolvedLastWeek)},
	}
	for _, kv := range rows {
		pdf.SetX(pageMargin)
		p.font("", 10, colMuted)
		pdf.CellFormat(70, 7, kv.Label, "B", 0, "L", false, 0, "")
		p.font("B", 10, colText)
		pdf.CellFormat(30, 7, kv.Value, "B", 1, "R", false, 0, "")
	}
	pdf.Ln(3)
	p.font("", 8.5, colMuted)
	p.para("I conteggi per gravità, degli host e degli asset riguardano tutti i finding che rispettano i filtri; "+
		"nuovi e risolti contano gli eventi della settimana su quei finding, qualunque sia il loro stato attuale.", 4.5)
	pdf.Ln(3)
	p.note(p.r.TruncationNote())
}

func (p *pdfWriter) assets() {
	pdf := p.pdf
	p.ensure(40)
	p.heading("Host")
	if len(p.r.Assets) == 0 {
		p.font("", 10, colMuted)
		p.para("Nessun finding con questi filtri.", 6)
		return
	}
	wOwner, wCrit, wEps, wCount, wSev := 38.0, 18.0, 16.0, 18.0, 30.0
	wAsset := p.width - wOwner - wCrit - wEps - wCount - wSev
	header := func() {
		pdf.SetX(pageMargin)
		pdf.SetFillColor(colPanel.r, colPanel.g, colPanel.b)
		p.font("B", 9, colText)
		pdf.CellFormat(wAsset, 7, "Host", "", 0, "L", true, 0, "")
		pdf.CellFormat(wOwner, 7, "Proprietario", "", 0, "L", true, 0, "")
		pdf.CellFormat(wCrit, 7, "Criticità", "", 0, "L", true, 0, "")
		pdf.CellFormat(wEps, 7, "Asset", "", 0, "R", true, 0, "")
		pdf.CellFormat(wCount, 7, "Finding", "", 0, "R", true, 0, "")
		pdf.CellFormat(wSev, 7, "Gravità massima", "", 1, "C", true, 0, "")
	}
	header()
	pdf.SetDrawColor(colLine.r, colLine.g, colLine.b)
	for _, a := range p.r.Assets {
		_, ph := pdf.GetPageSize()
		if pdf.GetY()+6.5 > ph-pageBottom {
			pdf.AddPage()
			header()
		}
		pdf.SetX(pageMargin)
		p.font("", 9, colText)
		pdf.CellFormat(wAsset, 6.5, p.fit(a.Asset, wAsset), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wOwner, 6.5, p.fit(a.Owner, wOwner), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wCrit, 6.5, p.fit(a.Criticality, wCrit), "B", 0, "L", false, 0, "")
		pdf.CellFormat(wEps, 6.5, fmt.Sprintf("%d", a.Endpoints), "B", 0, "R", false, 0, "")
		pdf.CellFormat(wCount, 6.5, fmt.Sprintf("%d", a.Count), "B", 0, "R", false, 0, "")
		x, y := pdf.GetXY()
		pdf.SetXY(x+2, y+0.75)
		p.badge(a.MaxSeverity, a.MaxLabel, wSev-4, 5)
		pdf.SetXY(pageMargin, y+6.5)
	}
	pdf.Ln(2)
	p.note(p.r.AssetsNote())
}
