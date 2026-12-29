package consegna

import (
	"strings"
	"testing"
)

func TestEscapeMarkdown(t *testing.T) {
	ostile := "**grassetto** [link](javascript:alert(1)) ![img](http://x/y.png) <script>x</script> `code` | cella\n# titolo"
	e := EscapeMarkdown(ostile)
	for _, s := range []string{"**", "[link]", "](", "<script>", "`code`", "\n", " | cella"} {
		if strings.Contains(e, s) {
			t.Errorf("%q non protetto in %q", s, e)
		}
	}
	if !strings.Contains(e, `\*\*grassetto\*\*`) || !strings.Contains(e, `\<script\>`) || !strings.Contains(e, `\|`) {
		t.Fatalf("escape inatteso: %q", e)
	}
	blocco := EscapeMarkdownBlocco("riga 1\n\n\n# riga 2\r\n- riga 3")
	if blocco != "riga 1\n\n\\# riga 2\n\\- riga 3" {
		t.Fatalf("blocco: %q", blocco)
	}
	if n := NeutralizzaMenzioni("@admin #12"); n != "@​admin #​12" {
		t.Fatalf("menzioni: %q", n)
	}
}

func TestCodiceRecintato(t *testing.T) {
	c := CodiceRecintato("a ``` b ```` c", "json")
	if !strings.HasPrefix(c, "`````json\n") || !strings.HasSuffix(c, "\n`````") {
		t.Fatalf("recinto troppo corto: %q", c)
	}
	if CodiceRecintato("x", "js;rm") != "```jsrm\nx\n```" {
		t.Fatal("linguaggio non ripulito")
	}
}

func TestPulisciOscuraEstratto(t *testing.T) {
	if p := Pulisci("a\r\nb\x00\tc   d e"); p != "a b c d e" {
		t.Fatalf("pulisci: %q", p)
	}
	e := Estratto([]byte("token=SEGRETO123 base64=U0VHUkVUTzEyMw==\n"+strings.Repeat("x", 1000)), "SEGRETO123")
	if strings.Contains(e, "SEGRETO123") || strings.Contains(e, "U0VHUkVUTzEyMw==") || len([]rune(e)) > MaxEstratto {
		t.Fatalf("estratto: %q", e)
	}
	if Tronca("àèìòù", 3) != "àè…" {
		t.Fatal("tronca rune")
	}
}
