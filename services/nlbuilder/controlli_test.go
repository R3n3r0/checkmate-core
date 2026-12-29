package nlbuilder

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
)

// Un campo con x-target nello schema è un bersaglio anche se il nome non
// lo dice: un dominio inventato lì va segnalato. Senza x-target lo stesso
// campo resta libero, come prima.
func TestControlliConfigXTarget(t *testing.T) {
	conX := json.RawMessage(`{"properties":{"origine":{"type":"string","x-target":"domain"},"lista":{"type":"array","items":{"type":"string","x-target":"host"}},"annidato":{"properties":{"dove":{"x-target":"host"}}}}}`)
	senzaX := json.RawMessage(`{"properties":{"origine":{"type":"string"}}}`)
	richiesta := "Scansiona acme.it"
	casi := []struct {
		schema json.RawMessage
		cfg    string
		errore string
	}{
		{conX, `{"origine":"altro.example"}`, "altro.example"},
		{conX, `{"origine":"portale.acme.it"}`, ""},
		{conX, `{"lista":["acme.it","evil.example"]}`, "evil.example"},
		{conX, `{"annidato":{"dove":"evil.example"}}`, "evil.example"},
		{conX, `{"altro":"evil.example"}`, ""},
		{senzaX, `{"origine":"altro.example"}`, ""},
		{nil, `{"origine":"altro.example"}`, ""},
	}
	for _, c := range casi {
		errs := controllaConfig(dto.NodeCreateDTO{Key: "n", Config: json.RawMessage(c.cfg)}, richiesta, c.schema)
		got := strings.Join(errs, " | ")
		switch {
		case c.errore == "" && got != "":
			t.Errorf("%s: errori inattesi: %s", c.cfg, got)
		case c.errore != "" && !strings.Contains(got, c.errore):
			t.Errorf("%s: atteso errore su %q, avuto %q", c.cfg, c.errore, got)
		}
	}
}
