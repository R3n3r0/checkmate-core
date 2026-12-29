package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestURLDaConfigEDaIngresso(t *testing.T) {
	srv := serverFinto(t)
	out, err := esegui(t, map[string]any{"urls": []string{srv.URL + "/example-org/shop/main/package-lock.json?token=segreto"}, "allow_insecure_http": true, "include_dev": false},
		map[string]any{"files": []any{
			map[string]any{"asset": srv.URL, "kind": "http-exposure", "key": "/composer.lock", "title": "x"},
			map[string]any{"asset": srv.URL, "kind": "http-exposure", "key": "/.env", "title": "non un lockfile"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	ps := pacchetti(t, out)
	var npm, php int
	for _, p := range ps {
		switch p["ecosystem"] {
		case "npm":
			npm++
			if p["origin"] != origProduzione || strings.Contains(p["file"].(string), "segreto") {
				t.Errorf("pacchetto npm: %v", p)
			}
		case "Packagist":
			php++
		}
		if p["dev"] == true {
			t.Errorf("dipendenza di sviluppo con include_dev=false: %v", p)
		}
	}
	if npm != 2 || php != 1 {
		t.Errorf("npm %d, packagist %d: %v", npm, php, ps)
	}
	somm := out.Data["summary"].(map[string]any)
	if somm["dev_skipped"].(int) != 2 {
		t.Errorf("summary: %v", somm)
	}
	b, _ := json.Marshal(out.Data)
	if strings.Contains(string(b), "segreto") {
		t.Error("query della URL nell'uscita")
	}
}

func TestOrigineEAssetDaURL(t *testing.T) {
	for raw, a := range map[string][2]string{
		"https://raw.githubusercontent.com/example-org/shop/main/package-lock.json": {"github.com/example-org/shop", origRepo},
		"https://gitlab.com/grp/sub/proj/-/raw/main/go.mod":                         {"gitlab.com/grp/sub/proj", origRepo},
		"https://www.example.com:8443/composer.lock":                                {"https://www.example.com:8443", origProduzione},
	} {
		u, _ := validaURL(raw, false)
		if assetDaURL(u) != a[0] || origineURL(u) != a[1] {
			t.Errorf("%s: %s %s", raw, assetDaURL(u), origineURL(u))
		}
	}
}

func TestFallimentiFermanoIlNodo(t *testing.T) {
	srv := serverFinto(t)
	for _, u := range []string{"/mancante/go.mod", "/soft404/go.mod", "/redirect/go.mod"} {
		_, err := esegui(t, map[string]any{"urls": []string{srv.URL + u}, "allow_insecure_http": true, "asset": "app"}, nil)
		if err == nil {
			t.Errorf("%s: nessun errore", u)
		}
	}
	// Oltre max_packages: errore, non un inventario tagliato.
	_, err := esegui(t, map[string]any{"text": fixture["pom.xml"], "filename": "pom.xml", "asset": "app", "max_packages": 2}, nil)
	if err == nil || !strings.Contains(err.Error(), "max_packages") {
		t.Errorf("tetto: %v", err)
	}
}
