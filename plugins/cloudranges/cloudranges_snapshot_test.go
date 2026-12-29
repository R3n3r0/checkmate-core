package cloudranges

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAzureLinkEstraneo(t *testing.T) {
	nuovaFonte(t)
	fixtureVecchia := fixture["/azure.html"]
	fixture["/azure.html"] = `<a href="https://evil.example/ServiceTags_Public_20261123.json">x</a>`
	t.Cleanup(func() { fixture["/azure.html"] = fixtureVecchia })

	idx, err := Carica(context.Background(), Opzioni{Provider: []string{Azure}})
	if err != nil {
		t.Fatal(err)
	}
	if fo := fontePer(idx, Azure); fo.Origine != OrigineSnapshot || !strings.Contains(fo.Avviso, "link") {
		t.Fatalf("un link fuori dall'host di download va ignorato: %+v", fo)
	}

	// Senza base solo download.microsoft.com in https.
	pag := []byte(`x http://download.microsoft.com/a/ServiceTags_Public_20261123.json y https://download.microsoft.com/download/7/1/d/ServiceTags_Public_20261123.json`)
	l, err := LinkAzure(pag, "")
	if err != nil || l != "https://download.microsoft.com/download/7/1/d/ServiceTags_Public_20261123.json" {
		t.Fatalf("%q %v", l, err)
	}
}

func TestSnapshotEmbedded(t *testing.T) {
	f := nuovaFonte(t)
	idx, err := Carica(context.Background(), Opzioni{SoloSnapshot: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Tutti {
		fo := fontePer(idx, p)
		if fo.Origine != OrigineSnapshot || fo.Intervalli == 0 || fo.Letto.IsZero() {
			t.Errorf("%s: snapshot vuoto o senza data: %+v", p, fo)
		}
	}
	for path, n := range f.visite {
		t.Errorf("con SoloSnapshot nessuna richiesta: %s %d", path, n)
	}
	// Prefissi stabili da anni: se cambiano lo snapshot va rigenerato.
	for ip, p := range map[string]string{"173.245.48.1": Cloudflare, "151.101.1.1": Fastly, "2606:4700::1": Cloudflare} {
		if got := idx.Provider(netip.MustParseAddr(ip)); got != p {
			t.Errorf("%s: %q, atteso %q", ip, got, p)
		}
	}
}

func TestSnapshotAndataRitorno(t *testing.T) {
	iv := map[string][]Intervallo{
		AWS:    {{Prefisso: netip.MustParsePrefix("3.5.0.0/16"), Provider: AWS, Servizio: "AMAZON", Regione: "eu-south-1"}},
		Oracle: {{Prefisso: netip.MustParsePrefix("152.67.128.0/19"), Provider: Oracle, Servizio: "OCI", Regione: "eu-milan-1"}},
	}
	data := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	gz, err := ScriviSnapshot(iv, map[string]string{AWS: "2026 11"}, data)
	if err != nil {
		t.Fatal(err)
	}
	s, err := leggiSnapshot(gz)
	if err != nil {
		t.Fatal(err)
	}
	if e := s[AWS]; e == nil || len(e.intervalli) != 1 || e.intervalli[0] != iv[AWS][0] || e.versione != "2026_11" || !e.letto.Equal(data) {
		t.Fatalf("%+v", s[AWS])
	}
	if e := s[Fastly]; e == nil || len(e.intervalli) != 0 || e.versione != "" {
		t.Fatalf("provider senza prefissi: %+v", e)
	}
	if _, err := leggiSnapshot([]byte("non gzip")); err == nil {
		t.Fatal("atteso errore")
	}
}
