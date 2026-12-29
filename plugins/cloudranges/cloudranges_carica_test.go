package cloudranges

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCaricaECerca(t *testing.T) {
	f := nuovaFonte(t)
	idx, err := Carica(context.Background(), Opzioni{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Tutti {
		if fo := fontePer(idx, p); fo.Origine != OrigineRete || fo.Avviso != "" {
			t.Errorf("%s: %+v", p, fo)
		}
	}
	if fo := fontePer(idx, AWS); fo.Intervalli != 3 || fo.Versione != "2026-11-26-10-00-00" {
		t.Errorf("AWS: 0.0.0.0/0 e il prefisso non valido vanno scartati: %+v", fo)
	}

	casi := []struct {
		ip       string
		provider string
		servizio string
		regione  string
		n        int
	}{
		{"3.5.1.7", AWS, "S3", "eu-south-1", 2}, // il piu' specifico per primo
		{"3.5.9.9", AWS, "AMAZON", "eu-south-1", 1},
		{"2600:1f14::1", AWS, "EC2", "eu-west-1", 1},
		{"34.1.210.1", GCP, "Google Cloud", "africa-south1", 1},
		{"20.50.2.10", Azure, "AzureAppService", "westeurope", 2},
		{"20.50.0.1", Azure, "AzureCloud", "westeurope", 1},
		{"2603:1020::5", Azure, "AzureAppService", "westeurope", 1},
		{"104.18.0.1", Cloudflare, "", "", 1},
		{"2606:4700::1111", Cloudflare, "", "", 1},
		{"151.101.1.1", Fastly, "", "", 1},
		{"::ffff:151.101.1.1", Fastly, "", "", 1},
		{"152.67.130.1", Oracle, "OCI", "eu-milan-1", 1},
		{"192.0.2.1", "", "", "", 0},
	}
	for _, c := range casi {
		et := idx.CercaTesto(c.ip)
		if len(et) != c.n {
			t.Errorf("%s: %d etichette %+v, attese %d", c.ip, len(et), et, c.n)
			continue
		}
		if c.n == 0 {
			if idx.Provider(netip.MustParseAddr(c.ip)) != "" {
				t.Errorf("%s: provider inatteso", c.ip)
			}
			continue
		}
		if et[0].Provider != c.provider || et[0].Servizio != c.servizio || et[0].Regione != c.regione {
			t.Errorf("%s: %+v", c.ip, et[0])
		}
	}
	if idx.CercaTesto("non-un-ip") != nil {
		t.Error("un valore che non e' un IP non ha etichette")
	}

	// Seconda esecuzione nel TTL: nessun download.
	prima := f.quante("/aws.json")
	idx, err = Carica(context.Background(), Opzioni{Provider: []string{"AWS"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.quante("/aws.json") != prima || fontePer(idx, AWS).Origine != OrigineCache || len(idx.Fonti()) != 1 {
		t.Errorf("attesa la cache: %+v", idx.Fonti())
	}
}

func TestRipieghi(t *testing.T) {
	f := nuovaFonte(t)
	ora := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	adesso = func() time.Time { return ora }
	t.Cleanup(func() { adesso = time.Now })

	if _, err := Carica(context.Background(), Opzioni{Provider: []string{AWS}}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.guasti["/aws.json"] = true
	f.mu.Unlock()

	// Scaduto il TTL, la fonte non risponde: si usa la copia in memoria.
	ora = ora.Add(25 * time.Hour)
	idx, err := Carica(context.Background(), Opzioni{Provider: []string{AWS}})
	if err != nil {
		t.Fatal(err)
	}
	fo := fontePer(idx, AWS)
	if fo.Origine != OrigineCache || !strings.Contains(fo.Avviso, "non aggiornato") || len(idx.Avvisi()) != 1 {
		t.Fatalf("attesa la cache con avviso: %+v", fo)
	}
	if strings.Contains(fo.Avviso, f.srv.URL) {
		t.Error("l'avviso non deve citare la URL")
	}

	// Oltre 30 giorni la copia non vale piu': snapshot.
	ora = ora.Add(31 * 24 * time.Hour)
	idx, err = Carica(context.Background(), Opzioni{Provider: []string{AWS}})
	if err != nil {
		t.Fatal(err)
	}
	if fo := fontePer(idx, AWS); fo.Origine != OrigineSnapshot || !strings.Contains(fo.Avviso, "snapshot") || fo.Intervalli == 0 {
		t.Fatalf("atteso lo snapshot: %+v", fo)
	}
}

func TestNetguard(t *testing.T) {
	Azzera()
	t.Cleanup(Azzera)
	t.Setenv(EnvBaseURL, "http://169.254.169.254")
	idx, err := Carica(context.Background(), Opzioni{Provider: []string{Fastly}})
	if err != nil {
		t.Fatal(err)
	}
	if fo := fontePer(idx, Fastly); fo.Origine != OrigineSnapshot || !strings.Contains(fo.Avviso, "bloccata") {
		t.Fatalf("i metadata cloud vanno bloccati da netguard: %+v", fo)
	}
}
