package settings

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/notifier"
)

// TestNotificaDefaultSpenta: senza riga la config è quella di default,
// spenta, senza autore.
func TestNotificaDefaultSpenta(t *testing.T) {
	s := storeDiProva(t, nil)
	got, err := s.Notifica()
	require.NoError(t, err)
	assert.False(t, got.Custom)
	assert.False(t, got.Config.Enabled)
	assert.Equal(t, notifier.CanaleWebhook, got.Config.Channel)
	assert.Nil(t, got.UpdatedAt)
	// Anche la config usata dal notifier è spenta.
	c, err := s.ConfigNotifica()
	require.NoError(t, err)
	assert.False(t, c.Enabled)
}

// TestNotificaRoundTrip: salvo e rileggo; nel DB resta il NOME della
// variabile, mai il segreto; UpdatedBy è valorizzato; DELETE ripristina.
func TestNotificaRoundTrip(t *testing.T) {
	s := storeDiProva(t, nil)
	in := notifier.Config{
		Enabled: true, Channel: notifier.CanaleSlack, URLEnv: "SLACK_WEBHOOK_URL",
		OnOpen: true, Reminder: true, ReminderBeforeMinutes: 30,
	}
	got, err := s.AggiornaNotifica(in, "token admin")
	require.NoError(t, err)
	assert.True(t, got.Custom)
	assert.True(t, got.Config.Enabled)
	assert.Equal(t, "SLACK_WEBHOOK_URL", got.Config.URLEnv)
	assert.Equal(t, 30, got.Config.ReminderBeforeMinutes)
	assert.Equal(t, "token admin", got.UpdatedBy)
	require.NotNil(t, got.UpdatedAt)

	// Nel DB c'è solo il nome della variabile, non un valore segreto.
	var row model.Setting
	require.NoError(t, s.db.Where("name = ?", chiaveNotifica).First(&row).Error)
	assert.Contains(t, row.Value, "SLACK_WEBHOOK_URL")
	assert.NotContains(t, row.Value, "hooks.slack.com")

	// La config del notifier riflette il salvataggio.
	c, err := s.ConfigNotifica()
	require.NoError(t, err)
	assert.True(t, c.Enabled && c.Reminder)

	// DELETE ripristina il default spento.
	got, err = s.RipristinaNotifica()
	require.NoError(t, err)
	assert.False(t, got.Custom)
	assert.False(t, got.Config.Enabled)
	_, err = s.RipristinaNotifica()
	require.NoError(t, err, "ripristinare due volte non è un errore")
}

// TestNotificaValidazione: le config non valide sono rifiutate sotto
// ErrValidazione e non si salvano.
func TestNotificaValidazione(t *testing.T) {
	s := storeDiProva(t, nil)
	casi := map[string]notifier.Config{
		"canale ignoto":          {Channel: "telegram"},
		"webhook senza url":      {Channel: notifier.CanaleWebhook},
		"slack url in chiaro":    {Channel: notifier.CanaleSlack, URL: "https://hooks.slack.com/x"},
		"env col valore":         {Channel: notifier.CanaleWebhook, URLEnv: "https://x"},
		"pagerduty senza chiave": {Channel: notifier.CanalePagerDuty},
		"email senza host":       {Channel: notifier.CanaleEmail, From: "a@e", To: []string{"b@e"}},
	}
	for nome, in := range casi {
		_, err := s.AggiornaNotifica(in, "x")
		assert.True(t, errors.Is(err, ErrValidazione), "%s: %v", nome, err)
	}
	got, err := s.Notifica()
	require.NoError(t, err)
	assert.False(t, got.Custom, "nessun salvataggio con una config non valida")
}

// TestNotificaNonToccaAltre: salvare la notifica non tocca SLA né LLM.
func TestNotificaNonToccaAltre(t *testing.T) {
	s := storeDiProva(t, nil)
	_, err := s.AggiornaSLA(AggiornaSLA{Critical: intp(3), High: intp(14), Medium: intp(60), Low: intp(0), Info: intp(0)}, "x")
	require.NoError(t, err)
	_, err = s.AggiornaNotifica(notifier.Config{Enabled: true, Channel: notifier.CanaleWebhook, URLEnv: "W"}, "y")
	require.NoError(t, err)
	assert.Equal(t, 3, s.PoliticaSLA().Critical)
	n, _ := s.Notifica()
	assert.True(t, n.Config.Enabled)
}

// TestNotificaRigaIllegibile: una riga corrotta non blocca il notifier (vale
// il default spento).
func TestNotificaRigaIllegibile(t *testing.T) {
	s := storeDiProva(t, nil)
	require.NoError(t, s.db.Save(&model.Setting{Name: chiaveNotifica, Value: `{non-json`}).Error)
	_, err := s.Notifica()
	assert.Error(t, err)
	c, err := s.ConfigNotifica()
	require.NoError(t, err)
	assert.False(t, c.Enabled)
	assert.False(t, strings.Contains(c.Channel, "non-json"))
}
