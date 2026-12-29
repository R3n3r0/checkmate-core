package findings

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestHostNonCambiaLIdentita: tre asset della stessa macchina restano tre
// finding, con il fingerprint di sempre, ma un host solo.
func TestHostNonCambiaLIdentita(t *testing.T) {
	s, db := newStore(t)
	fs := []plugincontract.Finding{
		{Asset: "127.0.0.1", Kind: "open-port", Key: "tcp/18765", Severity: plugincontract.SeverityLow, Title: "porta"},
		{Asset: "http://127.0.0.1:18765", Kind: "http-exposure", Key: "/.git", Severity: plugincontract.SeverityHigh, Title: "git"},
		{Asset: "http://127.0.0.1:18765/", Kind: "http-header", Key: "hsts", Severity: plugincontract.SeverityMedium, Title: "hsts"},
	}
	record(t, s, 1, model.RunSuccess, out(fs...))
	var rows []model.Finding
	db.Order("id").Find(&rows)
	if len(rows) != 3 {
		t.Fatalf("righe %d, attese 3", len(rows))
	}
	for i, r := range rows {
		if r.Host != "127.0.0.1" || r.Fingerprint != fs[i].Fingerprint() {
			t.Errorf("riga %d: host %q, fingerprint %s (atteso %s)", i, r.Host, r.Fingerprint, fs[i].Fingerprint())
		}
	}
	// Un secondo run identico non crea né risolve nulla.
	st := record(t, s, 2, model.RunSuccess, out(fs...))
	if st.New != 0 || st.Resolved != 0 {
		t.Fatalf("secondo run: %+v", st)
	}

	sum, err := s.Summary(0)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Assets != 1 || sum.FindingHosts != 1 || sum.Endpoints != 3 {
		t.Fatalf("host %d/%d, endpoint %d", sum.Assets, sum.FindingHosts, sum.Endpoints)
	}
	if len(sum.TopAssets) != 1 || sum.TopAssets[0].Asset != "127.0.0.1" || sum.TopAssets[0].Open != 3 ||
		sum.TopAssets[0].MaxSeverity != "high" || sum.TopAssets[0].Endpoints != 3 {
		t.Fatalf("top host %+v", sum.TopAssets)
	}
}

func TestHostsEFiltroHost(t *testing.T) {
	s, _ := newStore(t)
	var fs []plugincontract.Finding
	// 10.0.0.1: 25 endpoint, uno critico.
	for i := range 25 {
		sev := plugincontract.SeverityLow
		if i == 3 {
			sev = plugincontract.SeverityCritical
		}
		fs = append(fs, plugincontract.Finding{Asset: fmt.Sprintf("http://10.0.0.1:%d/", 8000+i), Kind: "http-header",
			Key: "hsts", Severity: sev, Title: "hsts"})
	}
	fs = append(fs,
		finding("10.0.0.2", "tcp/22", plugincontract.SeverityHigh, "ssh"),
		finding("10.0.0.2", "tcp/23", plugincontract.SeverityHigh, "telnet"),
		finding("10.0.0.3", "tcp/80", plugincontract.SeverityHigh, "http"),
		plugincontract.Finding{Asset: "workflow", Kind: "compliance", Key: "iso/a.8", Severity: plugincontract.SeverityMedium, Title: "controllo"},
		plugincontract.Finding{Asset: "CVE-2024-6387", Kind: "correlation", Key: "cve-spread/x", Severity: plugincontract.SeverityInfo, Title: "spread"},
	)
	record(t, s, 1, model.RunSuccess, out(fs...))

	page, err := s.Hosts(Filter{Status: model.FindingOpen, Page: 1, Size: 50})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 4 || len(page.Items) != 4 {
		t.Fatalf("host %d (%d), attesi 4: %+v", page.Total, len(page.Items), page.Items)
	}
	hosts := []string{}
	for _, it := range page.Items {
		hosts = append(hosts, it.Host)
	}
	// critico, poi high con 2, poi high con 1, poi il gruppo senza host.
	if strings.Join(hosts, ",") != "10.0.0.1,10.0.0.2,10.0.0.3," {
		t.Fatalf("ordine %q", hosts)
	}
	h1 := page.Items[0]
	if h1.Open != 25 || h1.MaxSeverity != "critical" || h1.BySeverity["critical"] != 1 || h1.BySeverity["low"] != 24 ||
		h1.BySeverity["info"] != 0 || h1.EndpointsTotal != 25 || len(h1.Endpoints) != MaxHostEndpoints {
		t.Fatalf("10.0.0.1: %+v", h1)
	}
	if h1.Endpoints[0] != "http://10.0.0.1:8000/" || time.Since(h1.LastSeen) > 2*time.Hour {
		t.Fatalf("endpoint o last_seen: %v %v", h1.Endpoints[0], h1.LastSeen)
	}
	none := page.Items[3]
	if none.Open != 2 || none.EndpointsTotal != 2 || strings.Join(none.Endpoints, ",") != "CVE-2024-6387,workflow" {
		t.Fatalf("senza host: %+v", none)
	}

	// Paginazione.
	page, err = s.Hosts(Filter{Status: model.FindingOpen, Page: 2, Size: 3})
	if err != nil || page.Total != 4 || len(page.Items) != 1 || page.Items[0].Host != "" {
		t.Fatalf("pagina 2: %+v %v", page, err)
	}
	// I filtri della lista valgono anche qui.
	page, err = s.Hosts(Filter{Status: model.FindingOpen, MinSeverity: plugincontract.SeverityHigh, Page: 1, Size: 50})
	if err != nil || page.Total != 3 || page.Items[0].Open != 1 {
		t.Fatalf("gravità minima: %+v %v", page, err)
	}

	// Filtro host sulla lista, anche per i finding senza host.
	count := func(f Filter) int64 {
		t.Helper()
		f.Page, f.Size = 1, 50
		p, err := s.List(f)
		if err != nil {
			t.Fatal(err)
		}
		return p.Total
	}
	if n := count(Filter{Status: model.FindingOpen, Host: "10.0.0.2"}); n != 2 {
		t.Fatalf("host=10.0.0.2: %d", n)
	}
	if n := count(Filter{Status: model.FindingOpen, Host: NoHost}); n != 2 {
		t.Fatalf("host=-: %d", n)
	}
	f, err := ParseFilter(func(k string) string { return map[string]string{"host": " 10.0.0.1 "}[k] })
	if err != nil || f.Host != "10.0.0.1" {
		t.Fatalf("ParseFilter host: %+v %v", f, err)
	}
	if n := count(f); n != 25 {
		t.Fatalf("host=10.0.0.1: %d", n)
	}

	// Riepilogo: gli host veri sono 3, il gruppo senza host non conta fra
	// gli host ma sta nella classifica.
	sum, err := s.Summary(0)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Assets != 3 || sum.Endpoints != 29 || len(sum.TopAssets) != 4 || sum.TopAssets[0].Endpoints != 25 {
		t.Fatalf("riepilogo: host %d, endpoint %d, top %+v", sum.Assets, sum.Endpoints, sum.TopAssets)
	}

	// Report: la tabella è per host.
	r, err := s.Report(Filter{Status: model.FindingOpen})
	if err != nil {
		t.Fatal(err)
	}
	if r.AssetsTotal != 4 || r.EndpointsTotal != 29 || len(r.Assets) != 4 || r.Assets[0].Asset != "10.0.0.1" || r.Assets[0].Endpoints != 25 {
		t.Fatalf("report: %d %d %+v", r.AssetsTotal, r.EndpointsTotal, r.Assets)
	}

	// CSV: la colonna host c'è.
	var buf bytes.Buffer
	if err := s.WriteCSV(&buf, Filter{Status: model.FindingOpen, Host: "10.0.0.3"}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv: %v %v", rows, err)
	}
	// host è la diciannovesima colonna: dopo vengono i metadati dell'host.
	if col := 18; rows[0][col] != "host" || rows[1][col] != "10.0.0.3" {
		t.Fatalf("colonna host: %v / %v", rows[0], rows[1])
	}
}
