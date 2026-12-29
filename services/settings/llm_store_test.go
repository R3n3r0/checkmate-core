package settings

import (
	"context"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Salvare, rileggere, cambiare senza chiave (resta), cancellare con "".
func TestStoreLLM(t *testing.T) {
	s := storeDiProva(t, nil)
	l, err := s.LLM()
	require.NoError(t, err)
	assert.False(t, l.APIKeySet)
	assert.Nil(t, l.UpdatedAt)

	key := "sk-proj-abcdefghijklmnop9876"
	l, err = s.AggiornaLLM(AggiornaLLM{BaseURL: " https://api.openai.com/v1/ ", Model: "gpt-4.1-mini", APIKey: ptr(key)}, "admin@example.com")
	require.NoError(t, err)
	assert.Equal(t, "https://api.openai.com/v1", l.BaseURL)
	assert.Equal(t, "gpt-4.1-mini", l.Model)
	assert.True(t, l.APIKeySet)
	assert.Equal(t, "9876", l.APIKeyHint)
	assert.Equal(t, "admin@example.com", l.UpdatedBy)
	require.NotNil(t, l.UpdatedAt)

	// Nel DB la chiave è solo cifrata.
	var row model.Setting
	require.NoError(t, s.db.First(&row, "name = ?", chiaveLLM).Error)
	assert.NotContains(t, row.Value, key)
	assert.NotContains(t, row.Value, "abcdefghijklmnop")

	r, err := s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, Risolta{BaseURL: "https://api.openai.com/v1", APIKey: key, Model: "gpt-4.1-mini", Fonte: FonteUI}, r)

	// api_key omessa: la chiave resta.
	l, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "https://openrouter.ai/api/v1", Model: "openai/gpt-4o"}, "altro")
	require.NoError(t, err)
	assert.True(t, l.APIKeySet)
	assert.Equal(t, "9876", l.APIKeyHint)
	r, err = s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Equal(t, key, r.APIKey)
	assert.Equal(t, "https://openrouter.ai/api/v1", r.BaseURL)

	// api_key "" la cancella.
	l, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "http://127.0.0.1:11434/v1", AllowHTTP: true, APIKey: ptr("")}, "altro")
	require.NoError(t, err)
	assert.False(t, l.APIKeySet)
	assert.Empty(t, l.APIKeyHint)
	r, err = s.Risolvi(context.Background())
	require.NoError(t, err)
	assert.Empty(t, r.APIKey)
	assert.Equal(t, DefaultModello, r.Model)

	// Validazione.
	_, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "http://127.0.0.1:11434/v1"}, "x")
	require.ErrorIs(t, err, ErrValidazione)
	_, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "https://a.example", Model: "con spazi"}, "x")
	require.ErrorIs(t, err, ErrValidazione)
	_, err = s.AggiornaLLM(AggiornaLLM{BaseURL: "https://a.example", APIKey: ptr("sk riga\nnuova")}, "x")
	require.ErrorIs(t, err, ErrValidazione)
}

func TestHint(t *testing.T) {
	assert.Equal(t, "", Hint("corta"))
	assert.Equal(t, "", Hint("sk-12345678"))
	assert.Equal(t, "6789", Hint("sk-123456789"))
}
