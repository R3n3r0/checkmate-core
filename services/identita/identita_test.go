package identita

import (
	"reflect"
	"strings"
	"testing"
)

// TestForma: la forma salvata è stabile, si rilegge uguale anche con i
// separatori nei valori, e salta doppioni e parti illeggibili.
func TestForma(t *testing.T) {
	casi := map[string]Identita{
		"persona:sub=s1;email=anna@example.com": DiPersona(" s1 ", "Anna@Example.com"),
		"persona:email=anna@example.com":        DiPersona("", "anna@example.com"),
		"persona:sub=s1":                        DiPersona("s1", ""),
		"apikey:id=4;nome=ci":                   DiAPIKey(4, "ci"),
		"apikey:nome=ci":                        DiAPIKey(0, "ci"),
		"token":                                 DiToken(),
		"ignoto":                                {Tipo: Ignoto},
		"":                                      DiPersona(" ", ""),
	}
	for want, i := range casi {
		if got := i.String(); got != want {
			t.Errorf("%+v: %q, atteso %q", i, got, want)
		}
	}
	strana := DiPersona("a;b=c,d%3B", "x,y@example.com")
	enc := Codifica([]Identita{strana, DiToken(), strana, {}, DiAPIKey(7, "k=v;w")})
	if strings.Count(enc, ",") != 2 {
		t.Fatalf("separatori nei valori non scritti: %q", enc)
	}
	got := Decodifica(enc + ",rotto,persona:sub,apikey:id=x")
	want := []Identita{strana, DiToken(), DiAPIKey(7, "k=v;w")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Decodifica(%q) = %+v", enc, got)
	}
	if Decodifica("") != nil || Codifica(nil) != "" {
		t.Fatal("vuoti")
	}
}

// TestLunghezze: i campi si troncano allo stesso modo per chi lancia e per
// chi decide, senza spezzare un carattere, e un'identità codificata sta
// sempre in MaxCodifica.
func TestLunghezze(t *testing.T) {
	lungo := strings.Repeat(";", 1000)
	i := DiPersona(lungo, strings.Repeat("é", 400))
	if s := i.String(); len(s) > MaxCodifica || Codifica([]Identita{i}) != s {
		t.Fatalf("persona più lunga di MaxCodifica: %d", len(s))
	}
	if !strings.HasSuffix(i.Email, "é") || len(i.Email) > maxEmail || len(i.Sub) != maxSub {
		t.Fatalf("troncamento: %d %d", len(i.Email), len(i.Sub))
	}
	if !i.Stessa(DiPersona(lungo+"x", "")) {
		t.Fatal("subject troncato non riconosciuto")
	}
	if got := Decodifica(i.String()); len(got) != 1 || got[0] != i {
		t.Fatalf("rilettura: %+v", got)
	}
	// Due identità che non stanno insieme: la seconda resta fuori intera.
	j := DiPersona(strings.Repeat("=", 255), strings.Repeat(",", 320))
	if enc := Codifica([]Identita{i, j}); enc != i.String() {
		t.Fatalf("Codifica oltre il massimo: %d", len(enc))
	}
}

// TestRiletturaConSpaziScoperti: uno spazio che resta ai lati dopo aver
// tolto un carattere di controllo, o dopo il troncamento, non c'è nel valore:
// la persona salvata e riletta coincide con quella che decide.
func TestRiletturaConSpaziScoperti(t *testing.T) {
	for _, c := range [][2]string{
		{"anna \x01", "anna@example.com \x01"},
		{"anna \x01", "anna@example.com \x7f"},
		{"\x01 anna", "\x01 anna@example.com"},
		{strings.Repeat("a", maxSub-1) + " b", ""},
		{"", strings.Repeat("a", maxEmail-1) + " b"},
	} {
		chi := DiPersona(c[0], c[1])
		if got := Decodifica(Codifica([]Identita{chi})); len(got) != 1 || got[0] != chi {
			t.Errorf("%q/%q: salvata %q, riletta %+v", c[0], c[1], chi, got)
		}
	}
	k := DiAPIKey(0, "ci \x01")
	if got := Decodifica(k.String()); len(got) != 1 || got[0] != k {
		t.Errorf("chiave %q riletta %+v", k, got)
	}
}

// TestStessa: una persona dal subject o dall'email, un token API dall'ID
// (dal nome solo se manca), i token statici fra loro; nessuno e Ignoto mai.
func TestStessa(t *testing.T) {
	anna := DiPersona("s1", "anna@example.com")
	casi := []struct {
		a, b Identita
		ok   bool
	}{
		{anna, DiPersona("s1", ""), true},
		{anna, DiPersona("", "ANNA@example.com"), true},
		{anna, DiPersona("s2", "anna@example.com"), true},
		{anna, DiPersona("s2", "bea@example.com"), false},
		{DiPersona("s1", ""), DiPersona("", "s1"), false},
		{anna, DiAPIKey(1, "s1"), false},
		{DiAPIKey(1, "ci"), DiAPIKey(1, "rinominata"), true},
		{DiAPIKey(1, "ci"), DiAPIKey(2, "ci"), false},
		{DiAPIKey(0, "ci"), DiAPIKey(2, "ci"), true},
		{DiAPIKey(0, "ci"), DiAPIKey(2, "cd"), false},
		{DiToken(), DiToken(), true},
		{Identita{Tipo: Ignoto}, Identita{Tipo: Ignoto}, false},
		{Identita{}, Identita{}, false},
		{DiSoggetto("persona", "anna@example.com"), DiPersona("", "anna@example.com"), true},
		{DiSoggetto("persona", "s1"), DiPersona("s1", "x@example.com"), true},
		{DiSoggetto("apikey", "ci"), DiAPIKey(9, "ci"), true},
		{DiSoggetto("trigger", "trigger 1"), DiToken(), false},
	}
	for n, c := range casi {
		if c.a.Stessa(c.b) != c.ok || c.b.Stessa(c.a) != c.ok {
			t.Errorf("caso %d: %s e %s, atteso %v", n, c.a, c.b, c.ok)
		}
	}
	if DiSoggetto("trigger", "t").Tipo != Ignoto || !DiSoggetto("agente", "x").Vuota() || !Fra([]Identita{DiToken(), anna}, DiPersona("s1", "")) {
		t.Fatal("DiSoggetto o Fra")
	}
}
