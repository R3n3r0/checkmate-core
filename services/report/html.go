package report

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"io"
)

// htmlCSS è l'unico stile della pagina. La CSP lo ammette per hash: niente
// 'unsafe-inline', niente attributi style, nessuna risorsa esterna.
const htmlCSS = `
:root { color-scheme: light; --text:#212529; --muted:#646a73; --line:#d2d6dc; --panel:#f3f4f6; --link:#1d4ed8; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: var(--text); font: 14px/1.5 system-ui, -apple-system, "Segoe UI", "Noto Sans", Roboto, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 32px 24px; }
h1 { font-size: 28px; margin: 0 0 8px; overflow-wrap: anywhere; }
h2 { font-size: 20px; border-bottom: 1px solid var(--line); padding-bottom: 4px; margin: 40px 0 16px; }
h3 { font-size: 16px; background: var(--panel); padding: 6px 10px; margin: 28px 0 12px; overflow-wrap: anywhere; }
h4 { font-size: 15px; margin: 0; overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.brand { color: var(--muted); font-size: 13px; margin-bottom: 4px; }
.note { background: #fef3c7; color: #b45309; font-weight: 600; padding: 8px 12px; margin: 16px 0; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
th { background: var(--panel); font-weight: 600; }
td.num, th.num { text-align: right; white-space: nowrap; }
dl.filters { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 12px 0; }
dl.filters dt { color: var(--muted); }
dl.filters dd { margin: 0; overflow-wrap: anywhere; }
.sev-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 16px; }
.sev-box { padding: 10px; text-align: center; }
.sev-box b { display: block; font-size: 24px; }
.badge { display: inline-block; padding: 1px 8px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.sev-critical { background: #7f1d1d; color: #fff; }
.sev-high { background: #dc2626; color: #fff; }
.sev-medium { background: #ea580c; color: #fff; }
.sev-low { background: #eab308; color: #212121; }
.sev-info { background: #2563eb; color: #fff; }
.kv { width: auto; }
.kv td { border: 0; padding: 2px 16px 2px 0; }
article { border-bottom: 1px solid var(--line); padding: 10px 0 14px; break-inside: avoid-page; }
.head { display: flex; gap: 10px; align-items: baseline; }
.meta { color: var(--muted); font-size: 12.5px; margin: 4px 0; }
.detail { white-space: pre-wrap; overflow-wrap: anywhere; margin: 6px 0; }
.refs { margin: 4px 0; padding-left: 20px; font-size: 13px; color: var(--link); overflow-wrap: anywhere; }
pre { background: var(--panel); padding: 8px; font-size: 11.5px; white-space: pre-wrap; overflow-wrap: anywhere; margin: 4px 0; }
.label { font-size: 12.5px; font-weight: 600; margin-top: 6px; }
.cover { padding: 48px 0 24px; }
@media print {
  main { max-width: none; padding: 0; }
  body { font-size: 11pt; }
  .cover, .page { break-after: page; }
  h2, h3 { break-after: avoid-page; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
@page { margin: 15mm; }
`

// HTMLContentSecurityPolicy è la CSP con cui va servito il report HTML:
// nessuno script, nessuna risorsa esterna, solo il foglio di stile della
// pagina (per hash).
var HTMLContentSecurityPolicy = func() string {
	sum := sha256.Sum256([]byte(htmlCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; " +
		"img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

var htmlTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.Title}}</title>
<style>{{.CSS}}</style>
</head>
<body>
<main>
<section class="cover page">
  <div class="brand">checkmate — vulnerability assessment continuo</div>
  <h1>{{.Title}}</h1>
  <div class="muted">Generato il {{.GeneratedAt}}</div>
  <h2>Filtri applicati</h2>
  <dl class="filters">{{range .Filters}}<dt>{{.Label}}</dt><dd>{{.Value}}</dd>{{end}}</dl>
  {{with .TruncationNote}}<p class="note">{{.}}</p>{{end}}
</section>

<section class="page">
  <h2>Sintesi</h2>
  <div class="sev-grid">{{range .Severities}}<div class="sev-box sev-{{.Severity}}"><b>{{.N}}</b>{{.Label}}</div>{{end}}</div>
  <table class="kv">
    <tr><td class="muted">Finding nel report</td><td class="num"><b>{{.Total}}</b></td></tr>
    <tr><td class="muted">Host coinvolti</td><td class="num"><b>{{.AssetsTotal}}</b></td></tr>
    <tr><td class="muted">Asset (endpoint) coinvolti</td><td class="num"><b>{{.EndpointsTotal}}</b></td></tr>
    <tr><td class="muted">Nuovi negli ultimi 7 giorni</td><td class="num"><b>{{.NewLastWeek}}</b></td></tr>
    <tr><td class="muted">Risolti negli ultimi 7 giorni</td><td class="num"><b>{{.ResolvedLastWeek}}</b></td></tr>
  </table>
  <p class="muted">I conteggi per gravità, degli host e degli asset riguardano tutti i finding che rispettano i filtri; nuovi e risolti contano gli eventi della settimana su quei finding, qualunque sia il loro stato attuale.</p>

  <h2>Host</h2>
  {{if .Assets}}
  <table>
    <thead><tr><th>Host</th><th>Proprietario</th><th>Criticità</th><th>Tag</th><th class="num">Asset</th><th class="num">Finding</th><th>Gravità massima</th></tr></thead>
    <tbody>{{range .Assets}}<tr><td>{{.Asset}}</td><td>{{.Owner}}</td><td>{{.Criticality}}</td><td>{{.Tags}}</td><td class="num">{{.Endpoints}}</td><td class="num">{{.Count}}</td><td><span class="badge sev-{{.MaxSeverity}}">{{.MaxLabel}}</span></td></tr>{{end}}</tbody>
  </table>
  {{with .AssetsNote}}<p class="note">{{.}}</p>{{end}}
  {{else}}<p class="muted">Nessun finding con questi filtri.</p>{{end}}
</section>

<section class="page">
  <h2>Finding per host</h2>
  {{with .TruncationNote}}<p class="note">{{.}}</p>{{end}}
  {{range .Groups}}
  <h3>{{.Asset}} <span class="muted">({{len .Findings}})</span></h3>
  {{if .HasMeta}}<div class="meta">Proprietario: {{.Owner}} · Criticità: {{.Criticality}} · Tag: {{.Tags}}</div>{{end}}
  {{range .Findings}}
  <article id="f{{.ID}}">
    <div class="head"><span class="badge sev-{{.Severity}}">{{.SeverityLabel}}</span><h4>{{.Title}}</h4></div>
    <div class="meta">Asset: {{.Asset}}<br>Tipo: {{.Kind}} · Chiave: {{.Key}} · Porta: {{.Port}} · Stato: {{.Status}}<br>Prima rilevazione: {{.FirstSeen}} · Ultima: {{.LastSeen}}{{with .Triage}}<br>Triage: {{.}}{{end}}</div>
    {{with .Detail}}<div class="detail">{{.}}</div>{{end}}
    {{if .References}}<div class="label">Riferimenti</div><ul class="refs">{{range .References}}<li>{{.}}</li>{{end}}</ul>{{end}}
    {{if .Evidence}}<div class="label">Evidence{{if .EvidenceTruncated}} <span class="muted">(troncata a {{$.MaxEvidence}} byte)</span>{{end}}</div><pre>{{.Evidence}}</pre>{{end}}
  </article>
  {{end}}
  {{else}}<p class="muted">Nessun finding con questi filtri.</p>{{end}}
</section>

<section>
  <h2>Appendice — Metodologia</h2>
  <p>{{.Methodology}}</p>
  {{if .Sources}}
  <table>
    <thead><tr><th>Workflow</th><th>Nodo</th><th>Plugin</th><th class="num">Finding</th></tr></thead>
    <tbody>{{range .Sources}}<tr><td>{{.Workflow}}</td><td>{{.Node}}</td><td>{{.Plugin}}</td><td class="num">{{.Findings}}</td></tr>{{end}}</tbody>
  </table>
  {{else}}<p class="muted">Nessun workflow ha prodotto finding con questi filtri.</p>{{end}}
</section>
</main>
</body>
</html>
`))

// WriteHTML scrive il report come pagina HTML autonoma: stile incorporato,
// nessuno script, nessuna risorsa esterna. Ogni valore passa
// dall'escaping di html/template.
func WriteHTML(w io.Writer, r *Report) error {
	return htmlTemplate.Execute(w, struct {
		*Report
		CSS         template.CSS
		Methodology string
		MaxEvidence int
	}{r, template.CSS(htmlCSS), Methodology, MaxEvidenceBytes})
}
