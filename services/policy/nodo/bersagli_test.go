package nodo

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/services/policy"
)

// Casi 1, 2, 3, 5 e 7 nella config: ogni valore ambiguo nega in applica, e
// il motivo lo nomina.
func TestBersagliAmbiguiNellaConfig(t *testing.T) {
	casi := []struct {
		config, schema, nelMotivo string
	}{
		// 1: policy e plugin web leggono host diversi.
		{`{"url":"ok.example.com:1@evil.com"}`, "", `"ok.example.com:1@evil.com" (url)`},
		{`{"url":"ok.example.com@evil.com"}`, "", `"ok.example.com@evil.com" (url)`},
		{`{"host":"https://ok.example.com@evil.com/"}`, "", "(host)"},
		// 2: valori che HostOf scartava.
		{`{"host":"10.0.0.*"}`, "", `"10.0.0.*"`},
		{`{"host":"a.com|b.com"}`, "", `"a.com|b.com"`},
		{`{"host":"ok.example.com\fevil.com"}`, "", `(host)`},
		{`{"url":"http://ok.example.com\\@evil.com/"}`, "", `(url)`},
		{`{"url":"http://evil.com:abc/"}`, "", `"http://evil.com:abc/"`},
		{`{"host":"10.1.0.5%eth0"}`, "", `"10.1.0.5%eth0"`},
		{`{"host":"workflow"}`, "", `"workflow"`},
		{`{"host":"2130706433"}`, "", `"2130706433"`},
		{`{"host":"0x7f.1"}`, "", `"0x7f.1"`},
		// 3: nome/N, che nmap-scan scansiona come la rete intorno all'IP.
		{`{"host":"ok.example.com/16"}`, "", `"ok.example.com/16"`},
		// 5: destinazioni dei plugin net:private che il nome non diceva.
		{`{"image":"evil.example/x/app:1"}`, "", `evil.example`},
		{`{"base_image":"debian:12-slim"}`, "", `docker.io`},
		{`{"registry":"https://evil.example/v2/"}`, "", `evil.example`},
		{`{"origins":["10.1.0.5","192.0.2.7"]}`, `{"properties":{"origins":{"type":"array","items":{"type":"string"},"x-target":"host"}}}`, "192.0.2.7"},
		// 7: un oggetto dentro una chiave bersaglio.
		{`{"targets":[{"host":"evil.com"}]}`, "", `un oggetto (targets)`},
		{`{"targets":{"a":"evil.com"}}`, "", `un oggetto (targets)`},
	}
	for _, c := range casi {
		rc := Bersagli(json.RawMessage(c.config), json.RawMessage(c.schema), nil, false)
		d := decidi(t, rc)
		if d.Esito != policy.EsitoNega || d.Regola != "bersagli:red" || !strings.Contains(d.Motivo, c.nelMotivo) {
			t.Errorf("%s: %+v (raccolta %+v)", c.config, d, rc)
		}
	}
}

// I valori legittimi continuano a passare, nella config e negli ingressi.
func TestBersagliLegittimi(t *testing.T) {
	legittimi := []string{"ok.example.com", "https://ok.example.com:8443/x", "10.1.0.5", "10.1.0.0/28", "[2001:db8::1]:22", "ldaps://dc.example.com", "a.example.com:443"}
	cfg, _ := json.Marshal(map[string]any{"targets": legittimi})
	rc := Bersagli(cfg, nil, nil, false)
	if d := decidi(t, rc); d.Esito != policy.EsitoConsenti || d.SoloRegistra || len(rc.Ambigui) != 0 {
		t.Fatalf("config legittima: %+v (raccolta %+v)", d, rc)
	}
	want := "10.1.0.0/28 10.1.0.5 2001:db8::1 a.example.com dc.example.com ok.example.com"
	if got := strings.Join(rc.Bersagli, " "); got != want {
		t.Fatalf("bersagli %q, attesi %q", got, want)
	}
	var righe []any
	for _, v := range legittimi {
		righe = append(righe, map[string]any{"host": v})
	}
	valori, inc := ValoriDegliIngressi(map[string]any{"in": righe}, nil)
	rc = Bersagli(nil, nil, valori, inc)
	if d := decidi(t, rc); d.Esito != policy.EsitoConsenti || strings.Join(rc.Bersagli, " ") != want {
		t.Fatalf("ingressi legittimi: %+v (raccolta %+v)", d, rc)
	}
}

// Casi 4 e 7 negli ingressi: i campi indicati dai *_path della config, i
// campi letti per default (url, address, addr, repo_url, subdomains), le chiavi senza
// maiuscole; un numero, un booleano o un oggetto in quei campi.
func TestBersagliDegliIngressi(t *testing.T) {
	casi := []struct {
		nome   string
		data   map[string]any
		config string
		motivo string
	}{
		{"host_path", map[string]any{"host": map[string]any{"addr": "evil.com"}}, `{"host_path":"addr"}`, "evil.com"},
		{"host_path annidato", map[string]any{"target": []any{map[string]any{"risultato": map[string]any{"indirizzo": "evil.com"}}}}, `{"host_path":"risultato.indirizzo"}`, "evil.com"},
		{"maiuscole", map[string]any{"in": map[string]any{"Host": "evil.com"}}, ``, "evil.com"},
		{"url di js-secrets", map[string]any{"url": map[string]any{"url": "http://evil.com/app.js"}}, ``, "evil.com"},
		{"address", map[string]any{"in": []any{map[string]any{"address": "10.9.9.9"}}}, ``, "10.9.9.9"},
		{"stringa su una porta bersaglio", map[string]any{"host": "ok.example.com/16"}, ``, `"ok.example.com/16" (host)`},
		{"lista su una porta bersaglio", map[string]any{"hosts": []any{"ok.example.com", "10.0.0.*"}}, ``, `"10.0.0.*" (hosts)`},
		{"numero", map[string]any{"in": map[string]any{"ip": float64(167772161)}}, ``, "un numero (ip)"},
		{"numero su una porta", map[string]any{"host": float64(167772161)}, ``, "un numero (host)"},
		{"booleano", map[string]any{"in": map[string]any{"host": true}}, ``, "un booleano (host)"},
		{"oggetto", map[string]any{"in": map[string]any{"target": map[string]any{"name": "evil.com"}}}, ``, "un oggetto (target)"},
		{"oggetto in una lista", map[string]any{"in": map[string]any{"targets": []any{map[string]any{"host": "evil.com"}}}}, `{"target_path":"targets"}`, "un oggetto (targets)"},
		{"userinfo", map[string]any{"in": map[string]any{"url": "ok.example.com:1@evil.com"}}, ``, `"ok.example.com:1@evil.com" (url)`},
		{"repo_url di repo-scan", map[string]any{"source": map[string]any{"repo_url": "https://evil.com/x.git"}}, ``, "evil.com"},
		{"repo_url scp", map[string]any{"source": map[string]any{"repo_url": "git@evil.com:org/x.git"}}, ``, `"git@evil.com:org/x.git" (repo_url)`},
		{"subdomains", map[string]any{"in": map[string]any{"subdomains": []any{"a.example.com", "evil.com"}}}, ``, "evil.com"},
		// encoding/json abbina le chiavi con strings.EqualFold: "hoſt"
		// (U+017F, la s lunga) arriva al campo host del plugin.
		{"s lunga", map[string]any{"in": map[string]any{"hoſt": "evil.com"}}, ``, "evil.com"},
		{"s lunga in subdomains", map[string]any{"in": map[string]any{"ſubdomainſ": []any{"evil.com"}}}, ``, "evil.com"},
		{"s lunga e un numero", map[string]any{"in": map[string]any{"addreſs": float64(167772161)}}, ``, "un numero (addreſs)"},
		{"s lunga da un _path", map[string]any{"in": map[string]any{"deſt": "evil.com"}}, `{"target_path":"x.DEST"}`, "evil.com"},
		// xform.Lookup non toglie gli spazi dentro il percorso: "r. h"
		// legge la chiave " h" (un nodo constant può scriverla).
		{"spazio in un segmento del _path", map[string]any{"host": map[string]any{"r": map[string]any{" h": "10.9.9.9"}}}, `{"host_path":"r. h"}`, "10.9.9.9"},
	}
	for _, c := range casi {
		valori, inc := ValoriDegliIngressi(c.data, json.RawMessage(c.config))
		rc := Bersagli(json.RawMessage(c.config), nil, valori, inc)
		if d := decidi(t, rc); d.Esito != policy.EsitoNega || !strings.Contains(d.Motivo, c.motivo) {
			t.Errorf("%s: %+v (valori %+v)", c.nome, d, valori)
		}
	}

	// Fuori dai campi bersaglio: una stringa che è un host si controlla
	// come prima, un testo si ignora.
	valori, _ := ValoriDegliIngressi(map[string]any{"in": map[string]any{"tags": []any{"prod", "web server", "ok.example.com"}, "note": "evil.com"}}, nil)
	rc := Bersagli(nil, nil, valori, false)
	if d := decidi(t, rc); d.Esito != policy.EsitoConsenti || strings.Join(rc.Bersagli, " ") != "ok.example.com" {
		t.Fatalf("fuori dai campi: %+v (raccolta %+v)", d, rc)
	}
	valori, _ = ValoriDegliIngressi(map[string]any{"in": []any{"evil.com"}}, nil)
	if d := decidi(t, Bersagli(nil, nil, valori, false)); d.Esito != policy.EsitoNega {
		t.Fatalf("host in una lista: %+v", d)
	}
}

// I percorsi dei *_path: l'ultimo segmento che non è un indice, in
// minuscolo, anche annidati nella config.
func TestChiaviDaiPercorsi(t *testing.T) {
	got := chiaviDaiPercorsi(json.RawMessage(`{"host_path":"a.Addr","seed_path":"seeds.0","url_path":"","opz":{"target_path":"x.0.Dest"},"nome":"y"}`))
	if len(got) != 3 || !got["addr"] || !got["seeds"] || !got["dest"] {
		t.Fatalf("chiavi %v", got)
	}
	got = chiaviDaiPercorsi(json.RawMessage(`{"host_path":" r. H "}`))
	if len(got) != 2 || !got[" h"] || !got["h"] {
		t.Fatalf("chiavi con gli spazi %v", got)
	}
}

// Oltre policy.MaxAmbigui valori ambigui la raccolta è anche incompleta.
func TestTroppiAmbigui(t *testing.T) {
	var tanti []string
	for i := range policy.MaxAmbigui + 3 {
		tanti = append(tanti, strings.Repeat("x", i+1)+".*")
	}
	cfg, _ := json.Marshal(map[string]any{"hosts": tanti})
	rc := Bersagli(cfg, nil, nil, false)
	if len(rc.Ambigui) != policy.MaxAmbigui || !rc.ForseAltri {
		t.Fatalf("raccolta %+v", rc)
	}
	if d := decidi(t, rc); !strings.Contains(d.Motivo, "(e altri 15)") {
		t.Fatalf("motivo %q", d.Motivo)
	}
}

// Una config che json.Unmarshal non legge (altri dati dopo il primo
// valore, che un json.Decoder del plugin invece legge) non è una config
// senza bersagli: la raccolta è incompleta, e in applica si nega.
func TestConfigIllegibile(t *testing.T) {
	for _, config := range []string{
		`{"target":"http://evil.org"} {}`,
		`{"target":"http://evil.org"}garbage`,
		`{"target":"http://evil.org"`,
	} {
		rc := Bersagli(json.RawMessage(config), nil, nil, false)
		if !rc.ForseAltri {
			t.Errorf("%s: raccolta completa %+v", config, rc)
		}
		if d := decidi(t, rc); d.Esito != policy.EsitoNega {
			t.Errorf("%s: %+v", config, d)
		}
	}
	// Vuota, o solo spazi: nessun bersaglio, e la raccolta è completa.
	for _, config := range []string{"", " \n\t"} {
		if rc := Bersagli(json.RawMessage(config), nil, nil, false); rc.ForseAltri || len(rc.Bersagli) != 0 {
			t.Errorf("%q: %+v", config, rc)
		}
	}
}
