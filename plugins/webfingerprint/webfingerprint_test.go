package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRiconosceStackWordPress(t *testing.T) {
	fissaOra(t)
	srv := sitoWordPress(t)
	out := esegui(t, `{"url":"`+srv.URL+`/","eol_offline":true}`, nil)
	fs := finding(t, out)

	for _, k := range []string{"nginx", "php", "wordpress", "jquery", "cloudflare", "bootstrap"} {
		if fs["web-technology|"+k] == nil {
			t.Errorf("tecnologia %s non riconosciuta: %v", k, chiavi(fs))
		}
	}
	if f := fs["web-technology|nginx"]; f != nil {
		if f["title"] != "Tecnologia: Nginx 1.18.0" || f["asset"] != srv.URL || f["severity"] != "info" {
			t.Errorf("finding nginx = %v", f)
		}
		ev := f["evidence"].(map[string]any)
		if ev["cpe"] != "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*" || ev["confidence"].(float64) < 90 {
			t.Errorf("evidence nginx = %v", ev)
		}
	}
	// La versione dall'intestazione del bundle vince su ver= della query.
	if f := fs["web-technology|jquery"]; f == nil || f["evidence"].(map[string]any)["version"] != "1.12.4" {
		t.Errorf("jquery = %v", f)
	}
	if f := fs["web-technology|bootstrap"]; f == nil || f["evidence"].(map[string]any)["version"] != "4.6.0" {
		t.Errorf("bootstrap = %v", f)
	}

	// EOL: nginx 1.18 e PHP 7.4 scaduti da piu' di un anno, jQuery 1 senza data.
	if f := fs["eol-software|nginx/1.18"]; f == nil || f["severity"] != "high" {
		t.Errorf("eol nginx = %v", f)
	}
	if f := fs["eol-software|php/7.4"]; f == nil || f["severity"] != "high" {
		t.Errorf("eol php = %v", f)
	}
	if f := fs["eol-software|jquery/1"]; f == nil || f["severity"] != "medium" {
		t.Errorf("eol jquery = %v", f)
	}
	// Cloudflare non ha versione: mai un eol-software senza versione.
	for k := range fs {
		if strings.HasPrefix(k, "eol-software|") {
			ev := fs[k]["evidence"].(map[string]any)
			if ev["version"] == "" {
				t.Errorf("eol-software senza versione: %s", k)
			}
		}
	}

	servizi := out.Data["services"].([]any)
	var nginx map[string]any
	for _, s := range servizi {
		if m := s.(map[string]any); m["product"] == "Nginx" {
			nginx = m
		}
		if m := s.(map[string]any); m["product"] == "Cloudflare" {
			t.Error("Cloudflare non ha CPE: niente riga services")
		}
	}
	if nginx == nil || nginx["cpe"] != "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*" || nginx["protocol"] != "tcp" || nginx["host"] != "127.0.0.1" {
		t.Errorf("riga services di nginx = %v", nginx)
	}

	fav := out.Data["favicons"].([]any)
	if len(fav) != 1 || fav[0].(map[string]any)["mmh3"] != HashFavicon(iconaFinta) {
		t.Errorf("favicon = %v", fav)
	}

	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "VALORE-COOKIE-RISERVATO") {
		t.Error("il valore di un cookie e' finito in uscita")
	}
}
