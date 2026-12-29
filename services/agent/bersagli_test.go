package agent

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/services/policy"
)

// Un campo dichiarato con x-target è un bersaglio anche se il nome non è nel
// vocabolario, in cima allo schema e negli oggetti annidati.
func TestBersagliDichiarati(t *testing.T) {
	raw := json.RawMessage(`{"type":"object","properties":{
		"origine": {"type":"string","x-target":"url"},
		"opzioni": {"type":"object","properties":{"verso":{"type":"array","items":{"type":"string","x-target":"host"}}}},
		"nota": {"type":"string"},
		"host": {"type":"string"}
	}}`)
	per, err := ParsePerimetro([]string{"example.com"})
	require.NoError(t, err)
	_, props, err := schemaStrumento(raw, per.Descrizione())
	require.NoError(t, err)

	bersagli := map[string]bool{}
	for _, p := range props {
		bersagli[p.Nome] = p.Bersaglio
	}
	assert.Equal(t, map[string]bool{"origine": true, "opzioni": false, "nota": false, "host": true}, bersagli)

	_, err = verificaArgomenti(map[string]any{"origine": "https://example.com/"}, props, per)
	assert.NoError(t, err)
	_, err = verificaArgomenti(map[string]any{"origine": "https://evil.com/"}, props, per)
	assert.ErrorContains(t, err, "fuori dal perimetro")
	_, err = verificaArgomenti(map[string]any{"host": "example.com", "opzioni": map[string]any{"verso": []any{"evil.com"}}}, props, per)
	assert.ErrorContains(t, err, "fuori dal perimetro")
	es, err := verificaArgomenti(map[string]any{"opzioni": map[string]any{"verso": []any{"example.com"}}}, props, per)
	require.NoError(t, err)
	assert.Equal(t, []string{"example.com"}, es.Coperte)

	// Senza x-target un nome fuori dal vocabolario non è un bersaglio.
	_, err = verificaArgomenti(map[string]any{"nota": "evil.com"}, props, per)
	assert.ErrorContains(t, err, "nessuna destinazione")
}

// Le voci esatte coperte da una chiamata: nomi e indirizzi sì, wildcard e
// reti no; per un argomento CIDR una rete del perimetro ha la precedenza
// sull'indirizzo uguale.
func TestPerimetroCopertura(t *testing.T) {
	per, err := ParsePerimetro([]string{"Example.com.", "*.svc.example.com", "::ffff:203.0.113.10", "198.51.100.0/24", "198.51.100.9"})
	require.NoError(t, err)
	assert.Equal(t, []string{"example.com", "*.svc.example.com", "203.0.113.10", "198.51.100.0/24", "198.51.100.9"}, per.Voci())

	casi := map[string]string{
		"https://example.com/x": "example.com",
		"a.svc.example.com":     "",
		"203.0.113.10":          "203.0.113.10",
		"203.0.113.10/32":       "203.0.113.10",
		"198.51.100.9":          "198.51.100.9",
		"198.51.100.9/32":       "",
		"198.51.100.7":          "",
	}
	for v, voce := range casi {
		d, err := estraiDestinazione(v, policy.TipoHost)
		require.NoError(t, err, v)
		got, ok := per.Ammette(d)
		assert.True(t, ok, v)
		assert.Equal(t, voce, got, v)
	}

	for v, atteso := range map[string]bool{
		"example.com": true, "203.0.113.10": true, "198.51.100.9": true,
		"*.svc.example.com": false, "198.51.100.0/24": false, "evil.com": false,
	} {
		assert.Equal(t, atteso, per.voceCopribile(v), v)
	}
}
