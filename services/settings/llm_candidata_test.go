package settings

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Se la chiave di cifratura cambia, la chiave API salvata non si decifra:
// errore chiaro, e GET resta leggibile (InUso non decifra).
func TestChiaveDiCifraturaCambiata(t *testing.T) {
	s := storeDiProva(t, nil)
	_, err := s.AggiornaLLM(AggiornaLLM{BaseURL: "https://api.openai.com/v1", APIKey: ptr("sk-abcdefghijkl")}, "a")
	require.NoError(t, err)
	s.cif = NuovoCifratore(chiaveEnv('q'), "")
	_, err = s.Risolvi(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reimpostala")
	assert.NotContains(t, err.Error(), "sk-abc")
	u := s.InUso()
	assert.Empty(t, u.Errore)
	assert.True(t, u.APIKeySet)
}

// Candidata: i valori del form prima di salvarli, con la chiave salvata se
// api_key è omessa.
func TestCandidata(t *testing.T) {
	s := storeDiProva(t, map[string]string{"OPENAI_API_KEY": "sk-ambiente"})
	_, err := s.AggiornaLLM(AggiornaLLM{BaseURL: "https://a.example/v1", APIKey: ptr("sk-salvata-123456")}, "a")
	require.NoError(t, err)

	r, err := s.Candidata(AggiornaLLM{BaseURL: "https://b.example/v1", Model: "m"})
	require.NoError(t, err)
	assert.Equal(t, Risolta{BaseURL: "https://b.example/v1", APIKey: "sk-salvata-123456", Model: "m", Fonte: FonteUI}, r)

	r, err = s.Candidata(AggiornaLLM{BaseURL: "https://b.example/v1", APIKey: ptr("sk-nuova")})
	require.NoError(t, err)
	assert.Equal(t, "sk-nuova", r.APIKey)

	r, err = s.Candidata(AggiornaLLM{BaseURL: "https://b.example/v1", APIKey: ptr("")})
	require.NoError(t, err)
	assert.Empty(t, r.APIKey)

	_, err = s.Candidata(AggiornaLLM{BaseURL: "http://8.8.8.8/v1", AllowHTTP: true})
	require.ErrorIs(t, err, ErrValidazione)

	// Il salvato non è cambiato.
	l, _ := s.LLM()
	assert.Equal(t, "https://a.example/v1", l.BaseURL)
}
