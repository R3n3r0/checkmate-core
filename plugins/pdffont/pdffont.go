// Package pdffont incorpora il font Noto Sans dei documenti PDF di
// checkmate: il report dei finding dell'host (services/report) e i plugin
// che compongono un PDF (exec-brief). Non e' un plugin: si compila dentro
// chi lo usa, e il font sta in un posto solo invece che in una copia per
// binario sorgente.
//
// Noto Sans (SIL Open Font License 1.1, vedi fonts/OFL.txt) copre latino,
// greco e cirillico; fpdf incorpora nel PDF solo i glifi usati.
package pdffont

import (
	_ "embed"

	"github.com/go-pdf/fpdf"
)

// Famiglia e' il nome con cui Registra carica il font in fpdf.
const Famiglia = "Noto"

var (
	//go:embed fonts/NotoSans-Regular.ttf
	Regolare []byte
	//go:embed fonts/NotoSans-Bold.ttf
	Grassetto []byte
)

// Registra carica Noto Sans normale e grassetto nel documento, con il nome
// Famiglia. Va chiamata dopo AliasNbPages, che fpdf considera nel subset.
func Registra(pdf *fpdf.Fpdf) {
	pdf.AddUTF8FontFromBytes(Famiglia, "", Regolare)
	pdf.AddUTF8FontFromBytes(Famiglia, "B", Grassetto)
}
