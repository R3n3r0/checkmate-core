package enrich

import (
	"context"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func TestLeggiFindings(t *testing.T) {
	f := plugincontract.Finding{Asset: "h", Kind: "cve", Key: "CVE-2024-0001", Title: "t"}
	// Lista di liste (collect dopo un ciclo), un elemento non valido.
	dati := map[string]any{"findings": []any{plugincontract.FindingsData([]plugincontract.Finding{f}), map[string]any{"asset": "x"}}}
	in, err := LeggiFindings(dati)
	if err != nil || !in.Presente || len(in.Findings) != 1 || in.Scartati != 1 || in.Findings[0].Severity != "info" {
		t.Fatalf("%+v %v", in, err)
	}
	// Slice tipizzata (runtime .so).
	in, _ = LeggiFindings(map[string]any{"findings": []plugincontract.Finding{f}})
	if len(in.Findings) != 1 {
		t.Fatal("slice tipizzata non letta")
	}
	in, _ = LeggiFindings(map[string]any{})
	if in.Presente {
		t.Fatal("porta assente non e' presente")
	}
	tanti := make([]plugincontract.Finding, MaxFindingsIngresso+1)
	for i := range tanti {
		tanti[i] = f
	}
	if _, err := LeggiFindings(map[string]any{"findings": tanti}); err == nil {
		t.Fatal("oltre il tetto atteso errore")
	}
}

func TestRaccogliAsset(t *testing.T) {
	dati := map[string]any{"assets": []any{"10.0.0.1, example.com", map[string]any{"ip": "10.0.0.2"}, "boh!", map[string]any{"host": "10.0.0.1"}}}
	fs := []plugincontract.Finding{{Asset: "https://www.example.org/x"}}
	r, err := RaccogliAsset(dati, fs, 10)
	if err != nil {
		t.Fatal(err)
	}
	var nomi []string
	for _, a := range r.Asset {
		nomi = append(nomi, a.Nome)
	}
	if len(nomi) != 4 || nomi[0] != "10.0.0.1" || nomi[1] != "example.com" || nomi[2] != "10.0.0.2" || nomi[3] != "www.example.org" {
		t.Fatalf("%v", nomi)
	}
	if len(r.NonValidi) != 1 {
		t.Fatalf("non validi: %v", r.NonValidi)
	}
	if _, err := RaccogliAsset(dati, fs, 3); err == nil {
		t.Fatal("oltre max atteso errore")
	}
}

func TestArricchisciNonAbbassa(t *testing.T) {
	f := plugincontract.Finding{Severity: "critical", References: []string{"https://a"}}
	if Arricchisci(&f, "x", map[string]any{"k": 1}, []string{"https://a", "javascript:x", "https://b"}, "high") {
		t.Fatal("non doveva salire")
	}
	if f.Severity != "critical" || len(f.References) != 2 || f.Evidence["x"] == nil {
		t.Fatalf("%+v", f)
	}
}

func TestChiave(t *testing.T) {
	t.Setenv("ENRICH_TEST_KEY", "segreto")
	if v, err := Chiave("api_key_env", "ENRICH_TEST_KEY", true); err != nil || v != "segreto" {
		t.Fatal(v, err)
	}
	if _, err := Chiave("api_key_env", "", true); err == nil {
		t.Fatal("obbligatoria")
	}
	if v, err := Chiave("api_key_env", "", false); err != nil || v != "" {
		t.Fatal("facoltativa")
	}
	_, err := Chiave("api_key_env", "abc-123-segreto", true)
	if err == nil {
		t.Fatal("un valore al posto del nome va rifiutato")
	}
	t.Setenv("ENRICH_TEST_VUOTA", "")
	if _, err := Chiave("api_key_env", "ENRICH_TEST_VUOTA", false); err == nil {
		t.Fatal("variabile indicata ma vuota")
	}
}

func TestLimitatore(t *testing.T) {
	l := &Limitatore{Max: 2, Finestra: 50 * time.Millisecond}
	inizio := time.Now()
	for i := 0; i < 3; i++ {
		if err := l.Attendi(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(inizio) < 40*time.Millisecond {
		t.Fatal("la terza richiesta doveva aspettare")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	l.Attendi(ctx)
	if err := l.Attendi(ctx); err != ErrTempo {
		t.Fatalf("atteso ErrTempo, %v", err)
	}
}

func TestEmetti(t *testing.T) {
	in := Ingresso{Presente: true, Findings: []plugincontract.Finding{{Asset: "a", Kind: "k", Key: "x", Title: "t", Severity: "info"}}}
	d := map[string]any{}
	Emetti(d, in, in.Findings, nil, true, false)
	if _, ok := d["findings"]; ok {
		t.Fatal("incompleto: niente findings")
	}
	if _, ok := d["unchecked"]; !ok {
		t.Fatal("incompleto: unchecked atteso")
	}
	d = map[string]any{}
	Emetti(d, Ingresso{}, nil, nil, false, true)
	if len(d) != 0 {
		t.Fatal("niente da guardare: nessuna porta")
	}
	d = map[string]any{}
	Emetti(d, in, in.Findings, nil, true, true)
	if _, ok := d["matched"]; ok {
		t.Fatal("matched vuoto non va emesso: attiverebbe i nodi a valle")
	}
}
