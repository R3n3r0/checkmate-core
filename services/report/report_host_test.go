package report

import (
	"bytes"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/services/findings"
)

// TestBuildGroupsByHost: gli asset della stessa macchina finiscono in un
// gruppo solo, ogni finding mostra il suo asset, e quelli senza host vanno
// sotto NoHostLabel.
func TestBuildGroupsByHost(t *testing.T) {
	d := sample()
	d.Findings = []dto.FindingDTO{
		item(1, "http://127.0.0.1:18765", "high", "Repository git esposto"),
		item(2, "127.0.0.1", "medium", "Porta aperta"),
		item(3, "workflow", "medium", "Controllo non soddisfatto"),
		item(4, "http://127.0.0.1:18765/", "low", "HSTS mancante"),
	}
	d.Total, d.AssetsTotal, d.EndpointsTotal = 4, 2, 4
	d.Assets = []dto.AssetSummary{
		{Asset: "127.0.0.1", Open: 3, MaxSeverity: "high", Endpoints: 3},
		{Asset: "", Open: 1, MaxSeverity: "medium", Endpoints: 1},
	}
	d.Filter.Host = "127.0.0.1"
	r := Build(d, "")
	if len(r.Groups) != 2 || r.Groups[0].Asset != "127.0.0.1" || r.Groups[1].Asset != NoHostLabel {
		t.Fatalf("gruppi: %+v", r.Groups)
	}
	if g := r.Groups[0].Findings; len(g) != 3 || g[0].Asset != "http://127.0.0.1:18765" || g[1].Asset != "127.0.0.1" || g[2].Asset != "http://127.0.0.1:18765/" {
		t.Fatalf("finding del gruppo: %+v", g)
	}
	if r.Assets[1].Asset != NoHostLabel || r.Assets[0].Endpoints != 3 || r.EndpointsTotal != 4 {
		t.Fatalf("tabella: %+v", r.Assets)
	}
	if last := r.Filters[len(r.Filters)-1]; last.Label != "Host" || last.Value != "127.0.0.1" {
		t.Fatalf("filtro host: %+v", r.Filters)
	}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Finding per host", "Host coinvolti", "Asset: http://127.0.0.1:18765/<br>", "<h3>— <span"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("manca %q", want)
		}
	}
	buf.Reset()
	if err := WritePDF(&buf, r, now); err != nil || !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatalf("PDF: %v", err)
	}
}

// TestHostMeta: proprietario, tag e criticità dell'host compaiono nella
// tabella e nell'intestazione del gruppo, escapati; "—" dove mancano, e
// niente riga dei metadati per un host che non ne ha.
func TestHostMeta(t *testing.T) {
	d := sample()
	meta := func(f *dto.FindingDTO) {
		f.Owner, f.Tags, f.Criticality = "<b>team-a</b>", []string{"dmz", "pci"}, "critical"
	}
	meta(&d.Findings[0])
	meta(&d.Findings[2])
	d.Assets[0].Owner, d.Assets[0].Tags, d.Assets[0].Criticality = "<b>team-a</b>", []string{"dmz", "pci"}, "critical"
	d.Filter.Tag, d.Filter.Owner, d.Filter.Criticality = "dmz", findings.NoValue, "high"
	r := Build(d, "")
	if a := r.Assets[0]; a.Owner != "<b>team-a</b>" || a.Tags != "dmz, pci" || a.Criticality != "Critica" || !a.HasMeta() {
		t.Fatalf("riga: %+v", a)
	}
	if a := r.Assets[1]; a.Owner != NoHostLabel || a.Tags != NoHostLabel || a.Criticality != NoHostLabel || a.HasMeta() {
		t.Fatalf("riga senza metadati: %+v", a)
	}
	if g := r.Groups[0]; g.Owner != "<b>team-a</b>" || g.Criticality != "Critica" {
		t.Fatalf("gruppo: %+v", g)
	}
	want := []KV{{"Tag", "dmz"}, {"Proprietario", "nessuno"}, {"Criticità minima", "Alta"}}
	if got := r.Filters[len(r.Filters)-3:]; got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("filtri: %+v", r.Filters)
	}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if strings.Contains(s, "<b>team-a") {
		t.Fatal("owner non escapato")
	}
	for _, w := range []string{"<th>Proprietario</th>", "&lt;b&gt;team-a&lt;/b&gt;", "Proprietario: &lt;b&gt;team-a&lt;/b&gt; · Criticità: Critica · Tag: dmz, pci"} {
		if !strings.Contains(s, w) {
			t.Fatalf("manca %q", w)
		}
	}
	if strings.Count(s, "Proprietario: ") != 1 {
		t.Fatal("riga dei metadati per un host che non ne ha")
	}
	buf.Reset()
	if err := WritePDF(&buf, r, now); err != nil || !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatalf("PDF: %v", err)
	}
}
