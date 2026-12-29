package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// package-vuln di osv-lookup con Debian 12 e i kind multi-CVE di
// scanner-import: proposto solo se tutte le CVE sono corrette o non affette.
func TestPackageVulnEMultiCVE(t *testing.T) {
	prepara(t)
	fs := []plugincontract.Finding{
		{Asset: "db1", Kind: "package-vuln", Key: "Debian:12/linux/CVE-2024-1086", Severity: "high", Title: "linux",
			Evidence: map[string]any{"ecosystem": "Debian:12", "package": "linux", "version": "6.1.76-1"}},
		{Asset: "db1", Kind: "package-vuln", Key: "Debian:12/apache2/DEBIAN-CVE-2021-41773", Severity: "high", Title: "apache2",
			Evidence: map[string]any{"ecosystem": "Debian:12", "package": "apache2", "version": "2.4.57-2"}},
		{Asset: "db1", Kind: "scanner-vuln", Key: "nessus/201194", Severity: "critical", Title: "OpenSSH < 9.8",
			Evidence: map[string]any{"cves": []any{"CVE-2024-6387", "CVE-2023-51385"}, "cpe": "cpe:/a:openbsd:openssh"}},
		{Asset: "app", Kind: "package-vuln", Key: "npm/lodash/CVE-2021-23337", Severity: "high", Title: "lodash",
			Evidence: map[string]any{"ecosystem": "npm", "package": "lodash", "version": "4.17.20"}},
	}
	inv := map[string]any{"asset": "db1", "ecosystem": "Debian:12", "packages": []any{map[string]any{"name": "openssh", "version": "1:9.2p1-2+deb12u3"}}}
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(fs), "packages": inv}, nil)
	ass := perKey(righe(t, out.Data["assessments"]))
	if a := ass["db1|Debian:12/linux/CVE-2024-1086"]; a["verdict"] != esitoCorretto {
		t.Fatalf("linux: %v", a)
	}
	if a := ass["db1|Debian:12/apache2/DEBIAN-CVE-2021-41773"]; a["verdict"] != esitoNonAffetto || a["likelihood"] != 0.95 {
		t.Fatalf("apache2 non affetto: %v", a)
	}
	if a := ass["db1|nessus/201194"]; a["verdict"] != esitoAffetto {
		t.Fatalf("una CVE aperta basta a non proporre: %v", a)
	}
	if a := ass["app|npm/lodash/CVE-2021-23337"]; a["verdict"] != esitoIgnoto || !strings.Contains(a["reason"].(string), "npm") {
		t.Fatalf("npm: %v", a)
	}
	fc := finding(t, out.Data["findings"])
	if len(fc) != 2 {
		t.Fatalf("fp-candidate: %+v", fc)
	}
}

// Red Hat: flussi EUS e principale, non affetto su RHEL 7, piattaforme non
// RHEL ignorate.
func TestRedHat(t *testing.T) {
	prepara(t)
	d, err := LeggiVEXRedHat([]byte(vexRedHatFinto))
	if err != nil {
		t.Fatal(err)
	}
	if st := d.Pacchetti["openssh"]["9"]; st.Stato != statoCorretto || len(st.Fix) != 2 {
		t.Fatalf("RHEL 9: %+v", st)
	}
	if st := d.Pacchetti["openssh"]["7"]; st.Stato != statoNonAffetto {
		t.Fatalf("RHEL 7: %+v", st)
	}
	if _, ok := d.Pacchetti["rhcos"]; ok {
		t.Fatal("OpenShift non è RHEL")
	}
	fs := []plugincontract.Finding{
		{Asset: "eus.example.com", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:8.7p1"}},
		{Asset: "main.example.com", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:8.7p1"}},
		{Asset: "old.example.com", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:7.4p1"}},
		{Asset: "rocky.example.com", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:8.7p1"}},
	}
	inv := []any{
		// Il flusso EUS 9.2 e' corretto dalla sua versione, piu' bassa di quella del principale.
		map[string]any{"name": "openssh", "version": "8.7p1-30.el9_2.4", "host": "eus.example.com"},
		map[string]any{"name": "openssh", "version": "8.7p1-38.el9", "host": "main.example.com"},
	}
	out := esegui(t, map[string]any{"assets": `[{"asset":"old.example.com","distro":"rhel:7"},{"asset":"rocky.*","distro":"rocky:9"}]`},
		map[string]any{"findings": plugincontract.FindingsData(fs), "packages": inv}, nil)
	ass := perKey(righe(t, out.Data["assessments"]))
	if a := ass["eus.example.com|CVE-2024-6387"]; a["verdict"] != esitoCorretto || a["distro_source"] != origineVersioneRPM {
		t.Fatalf("EUS: %v", a)
	}
	if a := ass["main.example.com|CVE-2024-6387"]; a["verdict"] != esitoAffetto {
		t.Fatalf("8.7p1-38.el9 < 8.7p1-38.el9_4.1: %v", a)
	}
	if a := ass["old.example.com|CVE-2024-6387"]; a["verdict"] != esitoNonAffetto || a["likelihood"] != 0.85 {
		t.Fatalf("RHEL 7 da config, pacchetto dal prodotto: %v", a)
	}
	if a := ass["rocky.example.com|CVE-2024-6387"]; a["verdict"] != esitoIgnoto {
		t.Fatalf("Rocky senza versione installata: %v", a)
	}
}

// Fonte giu': niente findings; la copia nello stato del nodo serve al run
// dopo, senza rete.
func TestFonteGiuECache(t *testing.T) {
	s := prepara(t)
	fs := []plugincontract.Finding{{Asset: "web1", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Evidence: map[string]any{"cpe": "cpe:/a:openbsd:openssh:9.2p1"}}}
	inv := map[string]any{"asset": "web1", "ecosystem": "Debian:12", "packages": []any{map[string]any{"name": "openssh", "version": "1:9.2p1-2+deb12u3"}}}
	dati := map[string]any{"findings": plugincontract.FindingsData(fs), "packages": inv}

	s.status.Store(http.StatusServiceUnavailable)
	out := esegui(t, map[string]any{}, dati, nil)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("findings con la fonte giù")
	}
	somm := out.Data["summary"].(map[string]any)
	if w, _ := json.Marshal(somm["warnings"]); !strings.Contains(string(w), "503") {
		t.Fatalf("avvisi: %s", w)
	}

	s.status.Store(0)
	out = esegui(t, map[string]any{}, dati, nil)
	if fc := finding(t, out.Data["findings"]); len(fc) != 1 {
		t.Fatalf("fp-candidate: %+v", fc)
	}
	stato := out.State
	if len(stato) == 0 || len(stato) > plugincontract.MaxStateBytes {
		t.Fatalf("stato: %d byte", len(stato))
	}

	// Processo nuovo (cache vuota), fonte giu': basta lo stato.
	azzeraCache()
	s.status.Store(http.StatusInternalServerError)
	prima := s.debian.Load()
	out = esegui(t, map[string]any{}, dati, stato)
	if fc := finding(t, out.Data["findings"]); len(fc) != 1 {
		t.Fatalf("dallo stato: %+v", out.Data["summary"])
	}
	if s.debian.Load() != prima {
		t.Fatal("bundle riscaricato nonostante la cache")
	}

	// Cache scaduta (oltre il TTL ma entro 30 giorni) e fonte giu': copia di
	// riserva con un avviso, controllo completo.
	adesso = func() time.Time { return time.Now().UTC().Add(48 * time.Hour) }
	out = esegui(t, map[string]any{}, dati, stato)
	if fc := finding(t, out.Data["findings"]); len(fc) != 1 {
		t.Fatalf("copia di riserva: %+v", out.Data["summary"])
	}
	if w, _ := json.Marshal(out.Data["summary"].(map[string]any)["warnings"]); !strings.Contains(string(w), "copia in cache") {
		t.Fatalf("avviso della copia: %s", w)
	}
}

// Contesto mancante: nessuna richiesta, esito unknown con il motivo.
func TestContestoMancante(t *testing.T) {
	s := prepara(t)
	fs := []plugincontract.Finding{
		{Asset: "x", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x"},
		{Asset: "y", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x", Port: 80},
		{Asset: "x", Kind: "risk", Key: "asset-score", Severity: "high", Title: "x"},
	}
	srv := []any{map[string]any{"host": "y", "port": 80, "product": "Apache httpd", "version": "2.4.57", "extra_info": "(Debian)"}}
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(fs), "services": srv}, nil)
	if s.richieste.Load() != 0 {
		t.Fatal("richieste senza contesto")
	}
	ass := righe(t, out.Data["assessments"])
	if len(ass) != 2 {
		t.Fatalf("valutati: %v", ass)
	}
	for _, a := range ass {
		if a["verdict"] != esitoIgnoto || a["reason"] == "" {
			t.Errorf("atteso unknown con motivo: %v", a)
		}
	}
	// Il controllo e' fatto (non c'era nulla da chiedere): findings vuoto.
	if fc, ok := out.Data["findings"]; !ok || len(finding(t, fc)) != 0 {
		t.Fatalf("findings: %v", fc)
	}
}
