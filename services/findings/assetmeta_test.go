package findings

import (
	"reflect"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// conMeta prepara quattro host con finding aperti e metadati su due:
// 10.0.0.1 (critico, team-a, dmz e pci), web.example.com (bassa, team-b,
// dmz). 10.0.0.2 e il gruppo senza host non hanno metadati.
func conMeta(t *testing.T) *Store {
	t.Helper()
	s, db := newStore(t)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/22", plugincontract.SeverityLow, "ssh"),
		finding("http://10.0.0.1:8080/", "tcp/8080", plugincontract.SeverityMedium, "http"),
		finding("10.0.0.2", "tcp/3306", plugincontract.SeverityCritical, "mysql"),
		finding("https://web.example.com/", "tcp/443", plugincontract.SeverityHigh, "tls"),
		finding("workflow", "iso", plugincontract.SeverityInfo, "controllo"),
	))
	metas := []model.AssetMeta{
		{Host: "10.0.0.1", Owner: "team-a", Tags: JoinTags([]string{"dmz", "pci"}), Criticality: "critical", CriticalityRank: 4},
		{Host: "web.example.com", Owner: "team-b", Tags: JoinTags([]string{"dmz"}), Criticality: "low", CriticalityRank: 1},
	}
	if err := db.Create(&metas).Error; err != nil {
		t.Fatal(err)
	}
	return s
}

func hostsOf(t *testing.T, s *Store, f Filter) []string {
	t.Helper()
	f.Page, f.Size = 1, 100
	page, err := s.List(f)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var out []string
	for _, it := range page.Items {
		if !seen[it.Host] {
			seen[it.Host] = true
			out = append(out, it.Host)
		}
	}
	return out
}

func TestFiltriSuiMetadati(t *testing.T) {
	s := conMeta(t)
	open := Filter{Status: model.FindingOpen}
	cases := []struct {
		name string
		f    func(Filter) Filter
		want []string
	}{
		{"tag dmz", func(f Filter) Filter { f.Tag = "dmz"; return f }, []string{"web.example.com", "10.0.0.1"}},
		{"tag pci", func(f Filter) Filter { f.Tag = "pci"; return f }, []string{"10.0.0.1"}},
		// "_" è un carattere jolly di LIKE: deve valere come lettera.
		{"tag con _", func(f Filter) Filter { f.Tag = "dm_"; return f }, nil},
		{"owner", func(f Filter) Filter { f.Owner = "team-b"; return f }, []string{"web.example.com"}},
		{"owner -", func(f Filter) Filter { f.Owner = NoValue; return f }, []string{"10.0.0.2", ""}},
		{"criticità minima high", func(f Filter) Filter { f.Criticality = "high"; return f }, []string{"10.0.0.1"}},
		{"criticità minima low", func(f Filter) Filter { f.Criticality = "low"; return f }, []string{"web.example.com", "10.0.0.1"}},
		{"criticità -", func(f Filter) Filter { f.Criticality = NoValue; return f }, []string{"10.0.0.2", ""}},
		{"tag e owner", func(f Filter) Filter { f.Tag, f.Owner = "dmz", "team-a"; return f }, []string{"10.0.0.1"}},
	}
	for _, c := range cases {
		if got := hostsOf(t, s, c.f(open)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, atteso %v", c.name, got, c.want)
		}
	}
}

func TestMetadatiNeiFinding(t *testing.T) {
	s := conMeta(t)
	page, err := s.List(Filter{Status: model.FindingOpen, Host: "10.0.0.1", Page: 1, Size: 10})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("%+v %v", page, err)
	}
	for _, it := range page.Items {
		if it.Owner != "team-a" || it.Criticality != "critical" || !reflect.DeepEqual(it.Tags, []string{"dmz", "pci"}) {
			t.Fatalf("metadati: %+v", it)
		}
	}
	page, _ = s.List(Filter{Status: model.FindingOpen, Host: "10.0.0.2", Page: 1, Size: 10})
	if it := page.Items[0]; it.Owner != "" || it.Criticality != "" || it.Tags == nil || len(it.Tags) != 0 {
		t.Fatalf("senza metadati: %+v", it)
	}
	d, err := s.Get(page.Items[0].ID)
	if err != nil || d.Tags == nil {
		t.Fatalf("dettaglio: %+v %v", d, err)
	}
	d, _ = s.Get(byHost(t, s, "web.example.com"))
	if d.Owner != "team-b" {
		t.Fatalf("dettaglio con metadati: %+v", d)
	}

	hp, err := s.Hosts(Filter{Status: model.FindingOpen, Page: 1, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hp.Items {
		if h.Tags == nil {
			t.Fatalf("tag nil: %+v", h)
		}
		got[h.Host] = h.Owner + "/" + h.Criticality
		if (h.AssetID != 0) != (h.Owner != "") {
			t.Fatalf("asset_id: %+v", h)
		}
	}
	want := map[string]string{"10.0.0.1": "team-a/critical", "10.0.0.2": "/", "web.example.com": "team-b/low", "": "/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts: %v", got)
	}
}

func byHost(t *testing.T, s *Store, host string) uint {
	t.Helper()
	page, err := s.List(Filter{Status: model.FindingOpen, Host: host, Page: 1, Size: 1})
	if err != nil || len(page.Items) == 0 {
		t.Fatalf("%s: %v", host, err)
	}
	return page.Items[0].ID
}
