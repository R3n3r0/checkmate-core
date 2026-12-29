package approvals

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/examplekit"
)

func TestConfig(t *testing.T) {
	imp, err := parseConfig(nil)
	if err != nil || imp.titolo != titoloDefault || imp.ruolo != model.RoleOperator ||
		imp.scadenza != DefaultTimeoutOre*time.Hour || imp.allaScadenza != ScadenzaRifiuta {
		t.Fatalf("default: %#v %v", imp, err)
	}
	imp, err = parseConfig(json.RawMessage(`{"approver_role":"ADMIN","approvers":["CISO@example.com"," ciso@example.com"],"timeout_hours":1,"on_timeout":"fail"}`))
	if err != nil || imp.ruolo != model.RoleAdmin || len(imp.approvatori) != 1 || imp.approvatori[0] != "ciso@example.com" ||
		imp.scadenza != time.Hour || imp.allaScadenza != ScadenzaFallisce {
		t.Fatalf("config completa: %#v %v", imp, err)
	}
	for _, raw := range []string{
		`{"approver_role":"viewer"}`,
		`{"timeout_hours":721}`,
		`{"timeout_hours":-1}`,
		`{"on_timeout":"approve"}`,
		`{"approvers":["non-una-email"]}`,
		`{"approvers":["a@example.com"],"signed_links":true}`,
		`{"title":"due\nrighe"}`,
		`{"title":"` + strings.Repeat("x", maxTitolo+1) + `"}`,
		`{"message":"` + strings.Repeat("x", maxMessaggio+1) + `"}`,
		`{"sconosciuto":1}`,
	} {
		if _, err := parseConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("config accettata: %s", raw)
		}
	}
	troppi := make([]string, maxApprovatori+1)
	for i := range troppi {
		troppi[i] = "a" + strings.Repeat("b", i) + "@example.com"
	}
	b, _ := json.Marshal(map[string]any{"approvers": troppi})
	if _, err := parseConfig(b); err == nil {
		t.Error("troppe email accettate")
	}
}

func TestBaseURLDaEnv(t *testing.T) {
	for in, atteso := range map[string]string{
		"":                               "",
		"https://checkmate.example.com/": "https://checkmate.example.com",
		"https://example.com/console":    "https://example.com/console",
		"http://localhost:8080":          "http://localhost:8080",
		"http://127.0.0.1:8080/":         "http://127.0.0.1:8080",
	} {
		got, err := BaseURLDaEnv(in)
		if err != nil || got != atteso {
			t.Errorf("%q: %q %v, atteso %q", in, got, err, atteso)
		}
	}
	for _, in := range []string{"http://checkmate.example.com", "ftp://x", "https://", "https://u:p@x.example", "https://x.example/?a=1", "https://x.example/#f", "checkmate.example.com"} {
		if _, err := BaseURLDaEnv(in); err == nil {
			t.Errorf("%q accettato", in)
		}
	}
}

func TestRiassuntoTroncato(t *testing.T) {
	if riassunto(nil) != "" {
		t.Fatal("riassunto di nil")
	}
	lungo := strings.Repeat("è", maxRiassunto)
	s := riassunto(lungo)
	if len(s) > maxRiassunto+len("…") || !strings.HasSuffix(s, "…") {
		t.Fatalf("riassunto di %d byte", len(s))
	}
	if !json.Valid([]byte(riassunto(map[string]any{"a": 1}))) {
		t.Fatal("riassunto corto non è JSON")
	}
}

func TestEsempiManifest(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw)
		return err
	})
}

func TestPulisciCommento(t *testing.T) {
	if got := pulisciCommento("  ok\x00\x1b[31m\nriga due\t "); got != "ok[31m\nriga due" {
		t.Fatalf("commento %q", got)
	}
	if n := len([]rune(pulisciCommento(strings.Repeat("x", 2*maxCommento)))); n > maxCommento+1 {
		t.Fatalf("commento di %d caratteri", n)
	}
}
