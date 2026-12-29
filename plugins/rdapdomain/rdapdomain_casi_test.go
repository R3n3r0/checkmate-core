package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func TestManifest(t *testing.T) {
	m := rdapdomain{}.Manifest()
	if m.Name != "rdap-domain" || m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", m)
	}
	var schema map[string]any
	if err := json.Unmarshal(m.ConfigSchema, &schema); err != nil {
		t.Fatalf("schema non valido: %v", err)
	}
	ok := false
	for _, p := range m.Outputs {
		if p.Name == plugincontract.FindingsPort && p.Type == plugincontract.TypeFindings {
			ok = true
		}
	}
	if !ok || m.UI.Type != "table" {
		t.Fatal("manca la porta findings o la UI table")
	}
}

func TestDominioInOrdine(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{"esempio.com": rdap("esempio.com", "2027-03-04T10:00:00Z",
		[]string{"client transfer prohibited", "client delete prohibited", "server update prohibited"}, &vero)})
	out := esegui(t, map[string]any{"domain": "www.Esempio.com."}, nil)
	fs := perChiave(t, out)
	if len(fs) != 1 {
		t.Fatalf("atteso solo expiry, ottenuti %v", fs)
	}
	f := fs["expiry"]
	if f["severity"] != "info" || f["asset"] != "esempio.com" || !strings.Contains(f["title"].(string), "2027-03-04") {
		t.Errorf("expiry = %v", f)
	}
	res := out.Data["result"].(map[string]any)
	if res["registrar"] != "MarkMonitor Inc." || res["registrar_iana_id"] != "292" {
		t.Errorf("registrar = %v / %v", res["registrar"], res["registrar_iana_id"])
	}
	if res["queried"] != "www.esempio.com" || res["domain"] != "esempio.com" {
		t.Errorf("domain = %v, queried = %v", res["domain"], res["queried"])
	}
	ns := res["nameservers"].([]any)
	if len(ns) != 2 || ns[0] != "ns1.esempio.com" || ns[1] != "ns2.esempio.com" {
		t.Errorf("nameserver = %v", ns)
	}
	epp := res["status_epp"].([]any)
	if len(epp) != 3 || epp[0] != "clientDeleteProhibited" || epp[1] != "clientTransferProhibited" {
		t.Errorf("stati EPP = %v", epp)
	}
	if res["dnssec"] != true || res["created"] != "2001-03-04T10:00:00Z" || res["days_to_expiry"] == nil {
		t.Errorf("result = %v", res)
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) < 6 {
		t.Fatalf("render = %s", out.Render)
	}
}

func TestScadenze(t *testing.T) {
	ora := fissaOra(t)
	casi := []struct {
		scadenza time.Time
		avviso   int
		sev      string
	}{
		{ora.Add(-24 * time.Hour), 30, "high"},
		{ora.Add(10 * 24 * time.Hour), 30, "medium"},
		{ora.Add(40 * 24 * time.Hour), 30, "info"},
		{ora.Add(40 * 24 * time.Hour), 60, "medium"},
	}
	for _, c := range casi {
		avvia(t, map[string]string{"esempio.com": rdap("esempio.com", c.scadenza.Format(time.RFC3339), []string{"client transfer prohibited"}, &vero)})
		fs := perChiave(t, esegui(t, map[string]any{"domain": "esempio.com", "warn_days": c.avviso}, nil))
		if fs["expiry"]["severity"] != c.sev {
			t.Errorf("scadenza %v, avviso %d: %v, attesa %s", c.scadenza, c.avviso, fs["expiry"]["severity"], c.sev)
		}
	}
}

// Un rinnovo cambia il titolo, non la Key: l'host lo vede come "cambiato".
func TestRinnovoStessaKey(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{"esempio.com": rdap("esempio.com", "2026-06-10T00:00:00Z", []string{"client transfer prohibited"}, &vero)})
	prima := perChiave(t, esegui(t, map[string]any{"domain": "esempio.com"}, nil))["expiry"]
	avvia(t, map[string]string{"esempio.com": rdap("esempio.com", "2027-06-10T00:00:00Z", []string{"client transfer prohibited"}, &vero)})
	dopo := perChiave(t, esegui(t, map[string]any{"domain": "esempio.com"}, nil))["expiry"]
	if prima["key"] != dopo["key"] || prima["title"] == dopo["title"] || prima["severity"] != "medium" || dopo["severity"] != "info" {
		t.Fatalf("prima %v, dopo %v", prima, dopo)
	}
}

func TestDNSSECETrasferimenti(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{
		"nonfirmato.it": rdap("nonfirmato.it", "2030-01-01T00:00:00Z", []string{"active"}, &falso),
		"ignoto.it":     rdap("ignoto.it", "2030-01-01T00:00:00Z", nil, nil),
		"bloccato.it":   rdap("bloccato.it", "2030-01-01T00:00:00Z", []string{"serverTransferProhibited"}, &vero),
	})
	fs := perChiave(t, esegui(t, map[string]any{"domain": "nonfirmato.it"}, nil))
	if fs["dnssec"]["severity"] != "low" || fs["transfer-lock"]["severity"] != "low" {
		t.Errorf("nonfirmato.it = %v", fs)
	}
	fs = perChiave(t, esegui(t, map[string]any{"domain": "ignoto.it"}, nil))
	if fs["dnssec"]["severity"] != "info" || !strings.Contains(fs["transfer-lock"]["detail"].(string), "non pubblica") {
		t.Errorf("ignoto.it = %v", fs)
	}
	fs = perChiave(t, esegui(t, map[string]any{"domain": "bloccato.it"}, nil))
	if fs["transfer-lock"] != nil || fs["dnssec"] != nil {
		t.Errorf("bloccato.it = %v", fs)
	}
}

func TestSenzaScadenzaEInCancellazione(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{
		"senzadata.com":  rdap("senzadata.com", "", []string{"client transfer prohibited"}, &vero),
		"cancellato.com": rdap("cancellato.com", "2027-01-01T00:00:00Z", []string{"pending delete", "redemption period"}, &vero),
	})
	if f := perChiave(t, esegui(t, map[string]any{"domain": "senzadata.com"}, nil))["expiry"]; f["severity"] != "info" || !strings.Contains(f["title"].(string), "non pubblicata") {
		t.Errorf("senza data = %v", f)
	}
	if f := perChiave(t, esegui(t, map[string]any{"domain": "cancellato.com"}, nil))["expiry"]; f["severity"] != "high" || !strings.Contains(f["title"].(string), "cancellazione") {
		t.Errorf("in cancellazione = %v", f)
	}
}
