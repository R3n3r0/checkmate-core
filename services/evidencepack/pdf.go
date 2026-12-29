package evidencepack

import (
	"bytes"
	"fmt"

	"github.com/go-pdf/fpdf"

	"go-va-continous-scanner/plugins/pdffont"
	"go-va-continous-scanner/services/findings"
)

// scriviPDF compone la sintesi. voci sono gli SHA-256 dei CSV.
func scriviPDF(d *dati, voci []voceFile, keyID string) ([]byte, error) {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.AliasNbPages("{nb}")
	pdffont.Registra(pdf)
	pdf.SetMargins(margine, margine, margine)
	pdf.SetAutoPageBreak(true, margineSotto)
	pdf.SetTitle(testoPDF(d.imp.titolo), true)
	pdf.SetCreator("checkmate", true)
	pdf.SetProducer("checkmate", true)
	pdf.SetCreationDate(d.generato)
	pdf.SetModificationDate(d.generato)
	pw, _ := pdf.GetPageSize()
	p := &pdfSintesi{pdf: pdf, largh: pw - 2*margine}
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		p.font("", 7, true)
		pdf.CellFormat(p.largh*0.75, 5, p.adatta("Supporto all'audit, non una certificazione. "+d.framework.Name, p.largh*0.75), "", 0, "L", false, 0, "")
		pdf.CellFormat(p.largh*0.25, 5, fmt.Sprintf("Pagina %d di {nb}", pdf.PageNo()), "", 0, "R", false, 0, "")
	})
	pdf.AddPage()

	p.font("", 9, true)
	p.para("checkmate — pacchetto di evidenze", 5)
	p.font("B", 18, false)
	p.para(d.imp.titolo, 9)
	p.font("", 10, false)
	p.para(fmt.Sprintf("%s. Periodo dal %s al %s (%d giorni). Generato il %s UTC.", d.framework.Name,
		d.da.Format("02/01/2006"), d.a.Format("02/01/2006"), d.imp.giorni, d.generato.Format("02/01/2006 15:04")), 5)
	p.para("Perimetro: "+perimetro(d.imp)+".", 5)
	pdf.Ln(2)
	p.font("", 9, true)
	p.para(avvertenza, 4.5)

	p.titolo("Riepilogo")
	run, riusciti := 0, 0
	for _, r := range d.run {
		run += r.Totali
		riusciti += r.Riusciti
	}
	ritardo := 0
	for _, g := range d.sla {
		ritardo += g.InRitardo
	}
	ader := "nessun risolto con scadenza nel periodo"
	if pct, ok := aderenza(d.sla); ok {
		ader = fmt.Sprintf("%.1f%% dei risolti entro la scadenza", pct)
	}
	coperti, totale, fuori := d.copertura()
	kv := [][2]string{
		{"Controlli in discussione", fmt.Sprintf("%d su %d", inDiscussione(d.controlli), len(d.controlli))},
		{"Finding aperti", fmt.Sprintf("%d (critical %d, high %d, medium %d, low %d, info %d)", d.totAperti,
			d.perGravita["critical"], d.perGravita["high"], d.perGravita["medium"], d.perGravita["low"], d.perGravita["info"])},
		{"Nuovi e risolti nel periodo", fmt.Sprintf("%d nuovi, %d risolti", d.nuoviPeriodo, d.risoltiPeriodo)},
		{"Aderenza SLA", ader},
		{"Aperti in ritardo sullo SLA", fmt.Sprintf("%d", ritardo)},
		{"Rischi accettati aperti", fmt.Sprintf("%d", d.totAccettati)},
		{"Run nel periodo", fmt.Sprintf("%d, di cui %d riusciti, su %d workflow", run, riusciti, len(d.run))},
		{"Copertura dell'inventario", fmt.Sprintf("%d host su %d con finding nel periodo, %d fuori inventario", coperti, totale, fuori)},
	}
	for _, r := range kv {
		p.riga([]string{r[0], r[1]}, []float64{60, p.largh - 60}, false)
	}
	for _, a := range d.avvisi {
		pdf.Ln(1)
		p.font("B", 8, false)
		pdf.SetTextColor(180, 83, 9)
		p.para(a, 4.5)
	}

	p.titolo("Aderenza SLA per gravità")
	l := []float64{30, 30, 30, 30, 30, p.largh - 150}
	p.riga([]string{"Gravità", "Giorni SLA", "Aperti", "In ritardo", "Risolti", "Entro SLA"}, l, true)
	for _, s := range findings.Severities {
		g := d.sla[string(s)]
		giorni := fmt.Sprintf("%d", g.Giorni)
		if g.Giorni == 0 {
			giorni = "—"
		}
		p.riga([]string{string(s), giorni, fmt.Sprintf("%d", g.Aperti), fmt.Sprintf("%d", g.InRitardo),
			fmt.Sprintf("%d", g.Risolti), fmt.Sprintf("%d", g.RisoltiInTempo)}, l, false)
	}

	p.titolo("Controlli")
	l = []float64{22, 62, 62, 16, p.largh - 162}
	p.riga([]string{"Controllo", "Titolo", "Stato", "Finding", "Fonte"}, l, true)
	for i, c := range d.controlli {
		if i == maxRighePDF {
			p.font("", 8, true)
			p.para(fmt.Sprintf("… altri %d controlli in %s", len(d.controlli)-i, fileControlli), 5)
			break
		}
		n := ""
		if c.Finding > 0 {
			n = fmt.Sprintf("%d", c.Finding)
		}
		p.riga([]string{c.ID, c.Titolo, c.Stato, n, c.Fonte}, l, false)
	}

	p.titolo("File del pacchetto")
	p.font("", 8, true)
	p.para("SHA-256 dei file di dati; manifest.json li elenca tutti ed è firmato ed25519 con la chiave "+keyID+" (GET /api/evidence-pack/public-key).", 4.5)
	l = []float64{45, p.largh - 45}
	for _, v := range voci {
		p.riga([]string{v.Name, v.SHA256}, l, false)
	}

	if err := pdf.Error(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
