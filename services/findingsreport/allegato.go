package findingsreport

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"

	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/report"
)

// contentType dei formati dell'allegato, gli stessi che notify ammette.
var contentType = map[string]string{
	FormatPDF:  "application/pdf",
	FormatHTML: "text/html; charset=utf-8",
	FormatCSV:  "text/csv; charset=utf-8",
}

// allegato compone il file del formato scelto. nil con attachment none o
// oltre max_attachment_bytes, con l'avviso.
func (e *Executor) allegato(imp impostazioni, filtro findings.Filter, doc *report.Report, data *findings.ReportData, html []byte) (map[string]any, string, error) {
	var corpo []byte
	switch imp.formato {
	case FormatNone:
		return nil, "", nil
	case FormatHTML:
		corpo = html
	case FormatPDF:
		var buf bytes.Buffer
		if err := report.WritePDF(&buf, doc, data.GeneratedAt); err != nil {
			return nil, "", fmt.Errorf("composizione del report PDF fallita: %w", err)
		}
		corpo = buf.Bytes()
	case FormatCSV:
		// Il CSV è l'elenco completo, non i primi max_findings: lo scrive lo
		// stesso codice dell'export della console, fermato al tetto.
		w := &scrittoreLimitato{max: imp.maxByte}
		if err := e.Findings.WriteCSV(w, filtro); err != nil {
			if errors.Is(err, errTroppoGrande) {
				return nil, fmt.Sprintf("CSV oltre max_attachment_bytes (%d): attachment non emessa. Restringi i filtri", imp.maxByte), nil
			}
			return nil, "", errLettura
		}
		corpo = w.buf.Bytes()
	}
	if len(corpo) > imp.maxByte {
		return nil, fmt.Sprintf("allegato %s di %d byte oltre max_attachment_bytes (%d): attachment non emessa. Restringi i filtri o abbassa max_findings", imp.formato, len(corpo), imp.maxByte), nil
	}
	return map[string]any{
		"filename":     fmt.Sprintf("findings-report-%s.%s", data.GeneratedAt.UTC().Format("2006-01-02"), imp.formato),
		"content_type": contentType[imp.formato],
		"base64":       base64.StdEncoding.EncodeToString(corpo),
		"size":         len(corpo),
	}, "", nil
}

// errTroppoGrande ferma la scrittura del CSV al tetto.
var errTroppoGrande = errors.New("allegato oltre il limite")

// scrittoreLimitato accumula fino a max byte, poi fallisce.
type scrittoreLimitato struct {
	buf bytes.Buffer
	max int
}

func (w *scrittoreLimitato) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, errTroppoGrande
	}
	return w.buf.Write(p)
}
