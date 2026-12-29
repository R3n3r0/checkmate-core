package settings

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// La precedenza è per blocco: con un endpoint o una chiave dalla console
// l'ambiente non conta; senza, vale l'ambiente; senza nessuno dei due,
// errore chiaro.
func TestPrecedenza(t *testing.T) {
	env := map[string]string{"OPENAI_API_KEY": "sk-ambiente", "OPENAI_BASE_URL": "http://localhost:8000/v1"}
	s := storeDiProva(t, env)

	r, err := s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, FonteAmbiente, r.Fonte)
	assert.Equal(t, "sk-ambiente", r.APIKey)
	assert.Equal(t, "http://localhost:8000/v1", r.BaseURL)
	assert.Equal(t, DefaultModello, r.Model)

	// Solo il modello dalla console: endpoint e chiave restano dell'ambiente.
	_, err = s.AggiornaLLM(AggiornaLLM{Model: "llama3.1"}, "a")
	require.NoError(t, err)
	r, err = s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, FonteAmbiente, r.Fonte)
	assert.Equal(t, "llama3.1", r.Model)

	// Endpoint dalla console senza chiave: la chiave dell'ambiente non parte.
	_, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "https://llm.example.org/v1"}, "a")
	require.NoError(t, err)
	r, err = s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, FonteUI, r.Fonte)
	assert.Empty(t, r.APIKey, "la chiave dell'ambiente non va mai a un endpoint scelto dalla console")
	u := s.InUso()
	assert.Equal(t, FonteUI, u.Fonte)
	assert.False(t, u.APIKeySet)

	// Chiave dalla console senza endpoint: api.openai.com.
	_, err = s.AggiornaLLM(AggiornaLLM{APIKey: ptr("sk-console-123456")}, "a")
	require.NoError(t, err)
	r, err = s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, DefaultBaseURL, r.BaseURL)
	assert.Equal(t, "sk-console-123456", r.APIKey)

	// Nulla da nessuna parte.
	vuoto := storeDiProva(t, nil)
	_, err = vuoto.Risolvi(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nessun modello LLM configurato")
	assert.Equal(t, FonteNessuna, vuoto.InUso().Fonte)

	// api.openai.com senza chiave.
	soloBase := storeDiProva(t, map[string]string{"OPENAI_BASE_URL": "https://api.openai.com/v1"})
	_, err = soloBase.Risolvi(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "manca la chiave API")

	// Un OPENAI_BASE_URL non valido dà un errore che lo nomina.
	rotto := storeDiProva(t, map[string]string{"OPENAI_BASE_URL": "https://u:p@x.example/v1"})
	_, err = rotto.Risolvi(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OPENAI_BASE_URL")
}
