package settings

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
)

func intp(n int) *int { return &n }

func TestSLASalvaERipristina(t *testing.T) {
	s := storeDiProva(t, nil)

	// Senza riga: i default, senza autore.
	got, err := s.SLA()
	require.NoError(t, err)
	assert.False(t, got.Custom)
	assert.Equal(t, findings.DefaultSLA(), got.Policy)
	assert.Equal(t, findings.DefaultSLA(), got.Default)
	assert.Nil(t, got.UpdatedAt)
	assert.Equal(t, findings.DefaultSLA(), s.PoliticaSLA())

	in := AggiornaSLA{Critical: intp(3), High: intp(14), Medium: intp(60), Low: intp(0), Info: intp(0)}
	got, err = s.AggiornaSLA(in, "token admin")
	require.NoError(t, err)
	assert.True(t, got.Custom)
	assert.Equal(t, findings.SLA{Critical: 3, High: 14, Medium: 60}, got.Policy)
	assert.Equal(t, "token admin", got.UpdatedBy)
	require.NotNil(t, got.UpdatedAt)
	assert.Equal(t, findings.SLA{Critical: 3, High: 14, Medium: 60}, s.PoliticaSLA())

	// Il salvataggio non tocca le altre impostazioni.
	_, err = s.AggiornaLLM(AggiornaLLM{Model: "llama3.1"}, "token admin")
	require.NoError(t, err)
	assert.Equal(t, 3, s.PoliticaSLA().Critical)
	l, _ := s.LLM()
	assert.Equal(t, "llama3.1", l.Model)

	got, err = s.RipristinaSLA()
	require.NoError(t, err)
	assert.False(t, got.Custom)
	assert.Equal(t, findings.DefaultSLA(), got.Policy)
	_, err = s.RipristinaSLA()
	require.NoError(t, err, "ripristinare due volte non è un errore")
}

func TestSLAValidazione(t *testing.T) {
	s := storeDiProva(t, nil)
	casi := map[string]AggiornaSLA{
		"campo mancante": {Critical: intp(7), High: intp(30), Medium: intp(90), Low: intp(180)},
		"negativo":       {Critical: intp(-1), High: intp(30), Medium: intp(90), Low: intp(180), Info: intp(0)},
		"oltre il tetto": {Critical: intp(7), High: intp(findings.MaxGiorniSLA + 1), Medium: intp(90), Low: intp(180), Info: intp(0)},
	}
	for nome, in := range casi {
		_, err := s.AggiornaSLA(in, "x")
		assert.True(t, errors.Is(err, ErrValidazione), "%s: %v", nome, err)
	}
	got, err := s.SLA()
	require.NoError(t, err)
	assert.False(t, got.Custom, "nessun salvataggio con un body non valido")
}

func TestSLARigaIllegibile(t *testing.T) {
	s := storeDiProva(t, nil)
	require.NoError(t, s.db.Save(&model.Setting{Name: chiaveSLA, Value: `{"critical":-5}`}).Error)
	_, err := s.SLA()
	assert.Error(t, err)
	// Per le liste dei finding vale il default, non l'errore.
	assert.Equal(t, findings.DefaultSLA(), s.PoliticaSLA())
}
