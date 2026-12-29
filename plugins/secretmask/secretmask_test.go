package secretmask

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// Valori finti, nella forma dei token veri.
const (
	tokenGH  = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	chiaveAK = "AKIA" + "IOSFODNN7EXAMPLE"
)

func TestImpronta(t *testing.T) {
	a := Impronta(tokenGH)
	if len(a) != LunghezzaImpronta || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("impronta %q", a)
	}
	// Stessa impronta qualunque sia il contorno: JS, .env, report.
	for _, v := range []string{" " + tokenGH + "\n", `"` + tokenGH + `"`, "'" + tokenGH + "'", "`\"" + tokenGH + "\"`"} {
		if Impronta(v) != a {
			t.Errorf("%q: impronta diversa", v)
		}
	}
	if Impronta(tokenGH+"x") == a {
		t.Error("segreti diversi, stessa impronta")
	}
	// Separazione di dominio: non e' lo SHA-256 nudo del segreto.
	nudo := sha256.Sum256([]byte(tokenGH))
	if strings.HasPrefix(hex.EncodeToString(nudo[:]), a) {
		t.Error("l'impronta non deve coincidere con sha256(segreto)")
	}
	// Stabile fra versioni del codice: se cambia, cambiano le chiavi dei finding.
	if got := Impronta("segreto-di-prova-1234"); got != Impronta("segreto-di-prova-1234") || Versione != "1" {
		t.Fatal("impronta non deterministica")
	}
}

func TestMaschera(t *testing.T) {
	casi := map[string]string{
		tokenGH:                        "ghp_****(40)",
		chiaveAK:                       "AKIA****(20)",
		"corto":                        "****(5)",
		"quindicicaratt":               "****(14)",
		"abcdefghijklmnopqrstuvwxyz01": "abc****(28)",
		strings.Repeat("z", 80):        "zzzz****(80)",
		"":                             "",
	}
	for in, atteso := range casi {
		if got := Maschera(in); got != atteso {
			t.Errorf("Maschera(%q) = %q, atteso %q", in, got, atteso)
		}
		if len(in) >= 8 && strings.Contains(Maschera(in), in) {
			t.Errorf("%q: la maschera contiene il segreto", in)
		}
	}
	// Mai la parte finale.
	if m := Maschera(tokenGH); strings.Contains(m, tokenGH[len(tokenGH)-4:]) {
		t.Errorf("la maschera mostra la coda: %q", m)
	}
}

func TestChiave(t *testing.T) {
	k, err := Chiave("github-pat", tokenGH, "assets/app.js", "")
	if err != nil || k != "github-pat/assets/app.js/"+Impronta(tokenGH) {
		t.Fatalf("%q %v", k, err)
	}
	if k2, _ := Chiave("github-pat", `"`+tokenGH+`"`, "/assets/app.js/"); k2 != k {
		t.Errorf("chiave instabile: %q", k2)
	}
	errati := []struct {
		regola, segreto string
		parti           []string
	}{
		{"GitHub PAT", tokenGH, nil},
		{"", tokenGH, nil},
		{"aws", "  ", nil},
		{"aws", chiaveAK, []string{"config?key=" + chiaveAK}},
		{"aws", chiaveAK, []string{"riga\nnuova"}},
		{"aws", chiaveAK, []string{strings.Repeat("p", 121)}},
	}
	for _, c := range errati {
		_, err := Chiave(c.regola, c.segreto, c.parti...)
		if err == nil {
			t.Errorf("%+v: atteso errore", c)
			continue
		}
		if strings.Contains(err.Error(), c.segreto) && strings.TrimSpace(c.segreto) != "" {
			t.Errorf("l'errore contiene il segreto: %v", err)
		}
	}
}

func TestEvidenzaERuleset(t *testing.T) {
	r := Ruleset{Nome: "betterleaks", Versione: "1.2.0"}
	if err := r.Valida(); err != nil || r.String() != "betterleaks@1.2.0" {
		t.Fatal(err)
	}
	for _, x := range []Ruleset{{Nome: "Better Leaks", Versione: "1"}, {Nome: "x", Versione: ""}, {Nome: "x", Versione: "1 2"}} {
		if x.Valida() == nil {
			t.Errorf("%+v: atteso errore", x)
		}
	}
	ev := Evidenza(r, chiaveAK)
	if ev["masked"] != "AKIA****(20)" || ev["hash"] != Impronta(chiaveAK) || ev["ruleset"] != "betterleaks" || ev["ruleset_version"] != "1.2.0" || ev["mask_version"] != Versione {
		t.Fatalf("%v", ev)
	}
	if Trapela(ev, chiaveAK) {
		t.Fatal("l'evidence contiene il segreto")
	}
}

func TestRedigiETrapela(t *testing.T) {
	interno := "abcdefgh12345678"
	esterno := "prefisso-" + interno + "-suffisso"
	testo := "token=" + tokenGH + " e poi " + esterno + " e " + interno
	r := Redigi(testo, interno, esterno, tokenGH, "corto")
	if Trapela(r, tokenGH, interno, esterno) {
		t.Fatalf("testo redatto con segreti: %q", r)
	}
	if !strings.Contains(r, "ghp_****(40)") || !strings.Contains(r, Maschera(esterno)) || !strings.Contains(r, "token=") {
		t.Errorf("%q", r)
	}

	dati := map[string]any{
		"result": []any{map[string]any{"line": "ok"}, map[string]any{"ctx": []string{"x", "y " + chiaveAK}}},
	}
	if !Trapela(dati, chiaveAK) || Trapela(dati, tokenGH) {
		t.Error("Trapela su strutture annidate")
	}
	if !Trapela(errors.New("fallito con "+chiaveAK), chiaveAK) || !Trapela([]byte(chiaveAK), chiaveAK) {
		t.Error("Trapela su errori e byte")
	}
	if !Trapela(map[string]any{chiaveAK: 1}, chiaveAK) {
		t.Error("Trapela sulle chiavi delle mappe")
	}
	if Trapela("abc", "abc") || Trapela("x", "") {
		t.Error("valori corti ignorati")
	}
}

func TestEntropia(t *testing.T) {
	if Entropia("") != 0 || Entropia("aaaa") != 0 {
		t.Fatal("entropia nulla")
	}
	if e := Entropia("ab"); e != 1 {
		t.Fatalf("ab: %v", e)
	}
	if Entropia(tokenGH) < 4 || Entropia("changeme") > 3 {
		t.Errorf("token %v, changeme %v", Entropia(tokenGH), Entropia("changeme"))
	}
}
