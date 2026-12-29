package findingsreport

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/report"
)

// riepilogo è quanto serve al testo Markdown e al sommario su result.
type riepilogo struct {
	titolo    string
	generato  time.Time
	confronto int
	data      *findings.ReportData
	// filtri sono quelli della copertina del report (report.Build).
	filtri []report.KV
	// trend ha confronto+1 punti: il primo è N giorni fa, l'ultimo adesso.
	trend *dto.FindingTrend
	// Eventi del periodo (gli ultimi confronto giorni) e del periodo prima.
	nuovi, nuoviPrima, risolti int64
	// ritardi sono gli aperti oltre la scadenza SLA, con gli stessi filtri.
	ritardi int64
}

// punto è il punto i dell'andamento; -1 è l'ultimo.
func (r riepilogo) punto(i int) dto.TrendPoint {
	if r.trend == nil || len(r.trend.Points) == 0 {
		return dto.TrendPoint{BySeverity: map[string]int64{}}
	}
	if i < 0 {
		i = len(r.trend.Points) - 1
	}
	return r.trend.Points[i]
}

func (r riepilogo) apertiOra() int64 { return r.punto(-1).Total }

// gravitaMassima è la gravità più alta fra gli aperti, info se non ce ne
// sono: la usa notify per l'emoji e per l'oggetto dell'email.
func (r riepilogo) gravitaMassima() string {
	ora := r.punto(-1)
	for _, s := range findings.Severities {
		if ora.BySeverity[string(s)] > 0 {
			return string(s)
		}
	}
	return string(plugincontract.SeverityInfo)
}

// testo rende sicuro un campo non fidato (titoli, asset e host arrivano da
// chi è stato scansionato): niente Markdown, link o menzioni iniettati.
func testo(s string) string {
	return consegna.NeutralizzaMenzioni(consegna.EscapeMarkdown(s))
}

// codice mostra asset, host e kind come codice in linea: dentro i backtick
// il Markdown non si interpreta, e un IP resta leggibile senza le barre
// rovesciate di testo. I backtick del valore si tolgono, così non può
// chiudere lo span.
func codice(s string) string {
	s = strings.ReplaceAll(consegna.Pulisci(s), "`", "'")
	if s == "" {
		return report.NoHostLabel
	}
	return "`" + consegna.NeutralizzaMenzioni(s) + "`"
}

func variazione(n int64) string {
	switch {
	case n > 0:
		return fmt.Sprintf("+%d", n)
	case n < 0:
		return fmt.Sprintf("−%d", -n)
	}
	return "invariato"
}

// giorni è "1 giorno" o "N giorni".
func giorni(n int) string {
	if n == 1 {
		return "1 giorno"
	}
	return fmt.Sprintf("%d giorni", n)
}

// markdown compone il riepilogo. Solo grassetto ed elenchi, niente tabelle
// né intestazioni: si legge allo stesso modo in un'email, in Teams e (con
// gli asterischi doppi visibili) in Slack.
func (r riepilogo) markdown() string {
	var b strings.Builder
	riga := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	ora, prima := r.punto(-1), r.punto(0)
	periodo := giorni(r.confronto)

	riga("**%s**", testo(r.titolo))
	riga("Generato il %s", r.generato.UTC().Format("2006-01-02 15:04 UTC"))
	if len(r.filtri) > 0 {
		parti := make([]string, 0, len(r.filtri))
		for _, kv := range r.filtri {
			parti = append(parti, kv.Label+": "+testo(kv.Value))
		}
		riga("Filtri: %s", strings.Join(parti, " · "))
	}
	riga("")
	riga("**%d finding aperti** (%s rispetto a %s fa, quando erano %d)", ora.Total, variazione(ora.Total-prima.Total), periodo, prima.Total)
	for _, s := range findings.Severities {
		k := string(s)
		riga("- %s: %d (%s fa: %d, %s)", report.SeverityLabel(k), ora.BySeverity[k], periodo, prima.BySeverity[k], variazione(ora.BySeverity[k]-prima.BySeverity[k]))
	}
	riga("")
	riga("- Nuovi negli ultimi %s: %d (nei %s prima: %d)", periodo, r.nuovi, periodo, r.nuoviPrima)
	riga("- Risolti negli ultimi %s: %d", periodo, r.risolti)
	riga("- In ritardo sullo SLA: %d", r.ritardi)
	if f := r.data.Filter; f.Overdue || f.RisoltiDal != nil {
		riga("- Nel report: %d finding", r.data.Total)
	}

	if n := min(len(r.data.Assets), TopHosts); n > 0 {
		riga("")
		riga("**Host più esposti**")
		for i, a := range r.data.Assets[:n] {
			host := report.NoHostLabel
			if a.Asset != "" {
				host = codice(a.Asset)
			}
			extra := ""
			if a.Criticality != "" {
				extra = ", criticità " + report.CriticalityLabel(a.Criticality)
			}
			riga("%d. %s: %d finding, massima %s%s", i+1, host, a.Open, report.SeverityLabel(a.MaxSeverity), extra)
		}
	}

	if n := min(len(r.data.Findings), TopFindings); n > 0 {
		riga("")
		riga("**I %d finding più gravi**", n)
		for i, d := range r.data.Findings[:n] {
			dove := d.Asset
			if d.Port > 0 {
				dove = fmt.Sprintf("%s:%d", d.Asset, d.Port)
				if d.Protocol != "" {
					dove += "/" + d.Protocol
				}
			}
			stato := ""
			switch {
			case d.Status == model.FindingResolved:
				stato = " (risolto)"
			case d.Overdue:
				stato = " (in ritardo)"
			}
			riga("%d. [%s] %s, %s (%s)%s", i+1, strings.ToUpper(d.Severity), testo(d.Title), codice(dove), codice(d.Kind), stato)
		}
	} else {
		riga("")
		riga("Nessun finding con questi filtri.")
	}
	if r.data.Total > int64(min(len(r.data.Findings), TopFindings)) && len(r.data.Findings) > 0 {
		riga("")
		riga("Il report completo (%d finding) è in allegato o nella pagina Finding della console.", r.data.Total)
	}
	return b.String()
}

// sommario sono i conteggi del riepilogo per l'uscita result.
func (r riepilogo) sommario() map[string]any {
	ora, prima := r.punto(-1), r.punto(0)
	return map[string]any{
		"title":             r.titolo,
		"generated_at":      r.generato.UTC().Format(time.RFC3339),
		"open":              ora.Total,
		"open_by_severity":  ora.BySeverity,
		"compare_days":      r.confronto,
		"open_before":       prima.Total,
		"open_delta":        ora.Total - prima.Total,
		"new":               r.nuovi,
		"new_previous":      r.nuoviPrima,
		"resolved":          r.risolti,
		"overdue":           r.ritardi,
		"report_total":      r.data.Total,
		"report_shown":      len(r.data.Findings),
		"report_truncated":  r.data.Truncated(),
		"hosts":             r.data.AssetsTotal,
		"trend_approximate": findings.TrendApprossimazione,
	}
}
