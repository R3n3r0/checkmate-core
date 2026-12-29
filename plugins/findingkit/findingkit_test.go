package findingkit

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestRaccogliForme(t *testing.T) {
	f1 := map[string]any{"asset": "10.0.0.1", "kind": "open-port", "key": "tcp/22", "title": "SSH", "port": 22.0}
	f2 := map[string]any{"asset": "10.0.0.1", "kind": "cve", "key": "CVE-2024-6387", "title": "x", "severity": "high"}
	f2bis := map[string]any{"asset": "10.0.0.1", "kind": "cve", "key": "CVE-2024-6387", "title": "x", "severity": "critical"}
	rotto := map[string]any{"asset": "", "kind": "cve", "key": "k", "title": "t"}
	data := map[string]any{
		"findings":   []any{f1, rotto},
		"findings_b": []any{[]any{f2}, []any{f2bis}},           // collect: lista di liste
		"findings_c": map[string]any{"a": []any{f1}, "b": nil}, // merge
	}
	r := Raccogli(data, PorteIngresso...)
	if len(r.Finding) != 2 || r.Scartati != 1 || r.Doppioni != 2 || len(r.Porte) != 3 {
		t.Fatalf("raccolta inattesa: %+v", r)
	}
	if r.Finding[1].Severity != plugincontract.SeverityCritical {
		t.Fatalf("a parità di impronta deve vincere la gravità più alta: %v", r.Finding[1].Severity)
	}
	// Slice tipizzata (runtime .so).
	r = Raccogli(map[string]any{"findings": []plugincontract.Finding{{Asset: "a", Kind: "k", Key: "x", Title: "t"}}}, "findings")
	if len(r.Finding) != 1 {
		t.Fatalf("slice tipizzata non letta: %+v", r)
	}
}

func TestGlob(t *testing.T) {
	casi := []struct {
		p, s string
		ok   bool
	}{
		{"*", "", true},
		{"10.0.0.*", "10.0.0.5", true},
		{"10.0.0.*", "10.0.1.5", false},
		{"*.example.com", "WWW.Example.com", true},
		{"https://*/admin", "https://a.b/admin", true},
		{"tcp/2?", "tcp/22", true},
		{"tcp/2?", "tcp/222", false},
		{"expiry*", "expiry:8443", true},
		{"a*b*c", "aXbYbZc", true},
		{"a*b*c", "aXbYbZ", false},
	}
	for _, c := range casi {
		if got := Glob(c.p, c.s); got != c.ok {
			t.Errorf("Glob(%q,%q)=%v, atteso %v", c.p, c.s, got, c.ok)
		}
	}
}

func TestHostEPorta(t *testing.T) {
	if h := Host("https://Shop.Example.com:8443/x"); h != "shop.example.com" {
		t.Fatal(h)
	}
	if h := Host("[::1]:22"); h != "::1" {
		t.Fatal(h)
	}
	if h := Host("10.0.0.1"); h != "10.0.0.1" {
		t.Fatal(h)
	}
	if p := Porta(plugincontract.Finding{Asset: "https://a.b"}); p != 443 {
		t.Fatal(p)
	}
	if p := Porta(plugincontract.Finding{Asset: "http://a.b:8080/x"}); p != 8080 {
		t.Fatal(p)
	}
	if p := Porta(plugincontract.Finding{Asset: "a.b", Port: 25}); p != 25 {
		t.Fatal(p)
	}
}

func TestElenco(t *testing.T) {
	type voce struct {
		A string `json:"a"`
	}
	var c struct {
		L Elenco[voce] `json:"l"`
	}
	// Lista JSON e testo che la contiene (dalla textarea della console).
	for _, raw := range []string{`{"l":[{"a":"x"}]}`, `{"l":"[{\"a\":\"x\"}]"}`} {
		c.L = nil
		if err := LeggiConfig([]byte(raw), &c); err != nil || len(c.L) != 1 || c.L[0].A != "x" {
			t.Fatalf("%s: %v %v", raw, c.L, err)
		}
	}
	if err := LeggiConfig([]byte(`{"l":"  "}`), &c); err != nil || c.L != nil {
		t.Fatal("testo vuoto = lista vuota")
	}
	for _, raw := range []string{`{"l":[{"b":1}]}`, `{"l":"[{\"b\":1}]"}`, `{"l":"non json"}`} {
		if err := LeggiConfig([]byte(raw), &c); err == nil {
			t.Errorf("accettato: %s", raw)
		}
	}
}

func TestVeroNumero(t *testing.T) {
	for _, v := range []any{true, "yes", 1.0, map[string]any{"x": 1}} {
		if !Vero(v) {
			t.Errorf("%v dovrebbe essere vero", v)
		}
	}
	for _, v := range []any{false, "no", 0.0, nil, map[string]any{}} {
		if Vero(v) {
			t.Errorf("%v dovrebbe essere falso", v)
		}
	}
	if n, ok := Numero("0.5"); !ok || n != 0.5 {
		t.Fatal(n)
	}
}
