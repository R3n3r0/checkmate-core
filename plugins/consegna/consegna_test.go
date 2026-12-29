package consegna

import (
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func init() {
	AttesaBase = time.Millisecond
	AttesaMassima = 5 * time.Millisecond
	RetryAfterMassimo = 10 * time.Millisecond
}

func finding(asset, kind, key, sev, titolo string) map[string]any {
	return map[string]any{"asset": asset, "kind": kind, "key": key, "severity": sev, "title": titolo}
}

func TestDecodificaFormeEDoppioni(t *testing.T) {
	a := finding("10.0.0.1", "open-port", "tcp/22", "low", "SSH")
	b := finding("10.0.0.1", "open-port", "tcp/22", "high", "SSH (alta)")
	c := finding("10.0.0.2", "cve", "CVE-1", "critical", "CVE")
	rotto := map[string]any{"asset": "x"}

	// Lista di liste (collect), con un doppione piu' grave e un elemento rotto.
	in, err := Decodifica([]any{[]any{a, rotto}, []any{b, c, "stringa"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Voci) != 2 || in.Doppioni != 1 || in.Scartati != 2 {
		t.Fatalf("voci=%d doppioni=%d scartati=%d", len(in.Voci), in.Doppioni, in.Scartati)
	}
	if in.Voci[0].Severity != plugincontract.SeverityCritical || in.Voci[1].Title != "SSH (alta)" {
		t.Fatalf("ordine o doppione sbagliati: %+v", in.Voci)
	}
	if in.Voci[1].Impronta != (plugincontract.Finding{Asset: "10.0.0.1", Kind: "open-port", Key: "tcp/22"}).Fingerprint() {
		t.Fatal("impronta diversa da quella dell'host")
	}

	// Oggetto con findings (l'esito di un nodo) e finding singolo.
	in, err = Decodifica(map[string]any{"findings": []any{a}})
	if err != nil || len(in.Voci) != 1 {
		t.Fatalf("oggetto con findings: %v %+v", err, in)
	}
	in, err = Decodifica(c)
	if err != nil || len(in.Voci) != 1 {
		t.Fatalf("finding singolo: %v %+v", err, in)
	}
	// Slice tipizzata (runtime .so).
	in, err = Decodifica([]plugincontract.Finding{{Asset: "h", Kind: "k", Key: "x", Title: "t"}})
	if err != nil || len(in.Voci) != 1 || in.Voci[0].Severity != plugincontract.SeverityInfo {
		t.Fatalf("slice tipizzata: %v %+v", err, in)
	}

	for _, v := range []any{nil, "testo", 3.0, []any{[]any{[]any{a}}}} {
		if _, err := Decodifica(v); err == nil {
			t.Errorf("%v: doveva fallire", v)
		}
	}
}

func TestDecodificaTetti(t *testing.T) {
	lunga := strings.Repeat("x", 5000)
	in, err := Decodifica([]any{map[string]any{
		"asset": "h", "kind": "k", "key": "x", "title": lunga, "port": 70000,
		"first_seen": "2026-01-01\nINIEZIONE", "references": []any{"https://a", "", strings.Repeat("u", 3000)},
	}})
	if err != nil || len(in.Voci) != 1 {
		t.Fatal(err)
	}
	v := in.Voci[0]
	if len([]rune(v.Title)) != maxTitolo || v.Port != 0 || strings.Contains(v.FirstSeen, "\n") || len(v.References) != 1 {
		t.Fatalf("tetti non applicati: %+v", v)
	}
}

func TestFiltraSogliaEEtichetta(t *testing.T) {
	in, _ := Decodifica([]any{finding("a", "k", "1", "low", "t"), finding("a", "k", "2", "high", "t")})
	min, err := Soglia("MEDIUM", plugincontract.SeverityInfo)
	if err != nil {
		t.Fatal(err)
	}
	tenute, sotto := FiltraSoglia(in.Voci, min)
	if len(tenute) != 1 || sotto != 1 {
		t.Fatalf("tenute=%d sotto=%d", len(tenute), sotto)
	}
	if _, err := Soglia("urgente", plugincontract.SeverityInfo); err == nil {
		t.Fatal("gravita' sconosciuta accettata")
	}
	if e := Etichetta(strings.Repeat("ab", 16)); e != "checkmate-abababababababab" {
		t.Fatalf("etichetta: %s", e)
	}
}
