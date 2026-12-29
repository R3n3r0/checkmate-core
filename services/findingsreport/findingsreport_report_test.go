package findingsreport

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

func TestReportMarkdownEPDF(t *testing.T) {
	src := &sorgenteFinta{finding: dueFinding()}
	out := esegui(t, nuovo(src), `{"title":"Settimanale","workflow_ids":[3,3,4],"hosts":["10.0.0.5","-"],"min_severity":"HIGH","tag":"prod","owner":"-","criticality":"high","include_resolved_days":30}`)

	f := src.filtri[0]
	if len(f.WorkflowIDs) != 2 || len(f.Hosts) != 2 || f.Hosts[1] != "" || f.MinSeverity != "high" || f.Tag != "prod" ||
		f.Owner != findings.NoValue || f.Criticality != "high" || f.Status != model.FindingOpen {
		t.Fatalf("filtro: %+v", f)
	}
	if f.RisoltiDal == nil || !f.RisoltiDal.Equal(ora.AddDate(0, 0, -30)) {
		t.Fatalf("risolti dal: %v", f.RisoltiDal)
	}
	if src.giorni != DefaultCompareDays {
		t.Fatalf("confronto: %d", src.giorni)
	}
	// Nuovi del periodo, nuovi del periodo prima, risolti del periodo.
	if strings.Join(src.eventi, ",") != "new 11-23 11-30,new 11-16 11-23,resolved 11-23 11-30" {
		t.Fatalf("eventi: %v", src.eventi)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("il report è una vista: niente uscita findings")
	}

	md := out.Data[PortReport].(string)
	for _, atteso := range []string{
		"**Settimanale**", "**2 finding aperti** (−1 rispetto a 7 giorni fa, quando erano 3)",
		"- Critica: 1 (7 giorni fa: 0, +1)", "- Alta: 1 (7 giorni fa: 3, −2)",
		"- Nuovi negli ultimi 7 giorni: 4 (nei 7 giorni prima: 4)", "1. `10.0.0.5`: 2 finding", "`10.0.0.5:23/tcp` (`open-port`) (in ritardo)", "- Risolti negli ultimi 7 giorni: 2",
		"- In ritardo sullo SLA: 1", "**Host più esposti**", "criticità Alta",
		"**I 2 finding più gravi**", "(in ritardo)", "Workflow: \\#\u200b3, \\#\u200b4",
	} {
		if !strings.Contains(md, atteso) {
			t.Errorf("manca %q in:\n%s", atteso, md)
		}
	}
	// Il titolo arriva da chi è stato scansionato: niente link né menzioni.
	if strings.Contains(md, "](https://evil") || strings.Contains(md, "@channel") {
		t.Fatalf("campo non fidato non protetto:\n%s", md)
	}
	if !strings.Contains(out.Data[PortHTML].(string), "<html") {
		t.Fatal("html mancante")
	}
	alert := out.Data[PortAlert].(map[string]any)
	if alert["title"] != "Settimanale: 2 finding aperti" || alert["severity"] != "critical" || alert["summary"] != md {
		t.Fatalf("alert: %+v", alert)
	}

	all := out.Data[PortAttachment].(map[string]any)
	pdf, err := base64.StdEncoding.DecodeString(all["base64"].(string))
	if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) || all["size"] != len(pdf) {
		t.Fatalf("allegato: %v %q", err, pdf[:min(len(pdf), 8)])
	}
	if all["filename"] != "findings-report-2026-11-30.pdf" || all["content_type"] != "application/pdf" {
		t.Fatalf("allegato: %+v", all)
	}
	res := out.Data[PortResult].(map[string]any)
	if res["open"] != int64(2) || res["open_delta"] != int64(-1) || res["overdue"] != int64(1) || res["warning"] != nil {
		t.Fatalf("result: %+v", res)
	}
	var render struct{ Text string }
	if json.Unmarshal(out.Render, &render); render.Text != md {
		t.Fatal("la resa del nodo è il riepilogo")
	}
}

func TestAllegatoFormatiETetto(t *testing.T) {
	src := &sorgenteFinta{finding: dueFinding(), csv: "id,severity\n1,critical\n"}
	out := esegui(t, nuovo(src), `{"attachment":"csv","compare_days":30,"max_findings":1}`)
	all := out.Data[PortAttachment].(map[string]any)
	b, _ := base64.StdEncoding.DecodeString(all["base64"].(string))
	if string(b) != src.csv || all["content_type"] != "text/csv; charset=utf-8" || !strings.HasSuffix(all["filename"].(string), ".csv") {
		t.Fatalf("csv: %+v %q", all, b)
	}
	if src.giorni != 30 || out.Data[PortResult].(map[string]any)["report_shown"] != 1 {
		t.Fatalf("confronto o max_findings: %d %+v", src.giorni, out.Data[PortResult])
	}

	out = esegui(t, nuovo(src), `{"attachment":"html"}`)
	all = out.Data[PortAttachment].(map[string]any)
	b, _ = base64.StdEncoding.DecodeString(all["base64"].(string))
	if string(b) != out.Data[PortHTML] || !strings.HasPrefix(all["content_type"].(string), "text/html") {
		t.Fatal("l'allegato html è lo stesso report della porta html")
	}

	out = esegui(t, nuovo(src), `{"attachment":"none"}`)
	if _, ok := out.Data[PortAttachment]; ok {
		t.Fatal("attachment none: nessun allegato")
	}

	// Oltre il tetto né allegato né html, e il riepilogo lo dice.
	out = esegui(t, nuovo(src), `{"max_attachment_bytes":1024}`)
	if _, ok := out.Data[PortAttachment]; ok {
		t.Fatal("allegato oltre il tetto emesso")
	}
	if _, ok := out.Data[PortHTML]; ok {
		t.Fatal("html oltre il tetto emesso")
	}
	if w, _ := out.Data[PortResult].(map[string]any)["warning"].(string); !strings.Contains(w, "max_attachment_bytes") {
		t.Fatalf("avviso: %q", w)
	}
	if out.Data[PortReport] == "" {
		t.Fatal("il riepilogo resta")
	}
	src.csv = strings.Repeat("x", 2048)
	out = esegui(t, nuovo(src), `{"attachment":"csv","max_attachment_bytes":1024}`)
	if _, ok := out.Data[PortAttachment]; ok {
		t.Fatal("csv oltre il tetto emesso")
	}
}
