package settings

import (
	"path/filepath"
	"strings"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func storeDiProva(t *testing.T, env map[string]string) *Store {
	t.Helper()
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "s.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Setting{}))
	s := NuovoStore(db, NuovoCifratore("", filepath.Join(t.TempDir(), NomeFileChiave)))
	s.env = func(k string) string { return env[k] }
	return s
}

func ptr(s string) *string { return &s }

func TestValidaBaseURL(t *testing.T) {
	ok := map[string]struct {
		allowHTTP bool
		atteso    string
	}{
		"https://api.openai.com/v1":            {false, "https://api.openai.com/v1"},
		"https://API.OpenAI.com/v1/":           {false, "https://api.openai.com/v1"},
		"https://openrouter.ai/api/v1":         {false, "https://openrouter.ai/api/v1"},
		"https://x.openai.azure.com/openai/v1": {false, "https://x.openai.azure.com/openai/v1"},
		"http://localhost:11434/v1":            {true, "http://localhost:11434/v1"},
		"http://127.0.0.1:8000/v1":             {true, "http://127.0.0.1:8000/v1"},
		"http://192.168.1.20:1234/v1":          {true, "http://192.168.1.20:1234/v1"},
		"http://10.0.0.5/v1":                   {true, "http://10.0.0.5/v1"},
		"http://[::1]:11434/v1":                {true, "http://[::1]:11434/v1"},
		"http://[fd00::5]:8000/v1":             {true, "http://[fd00::5]:8000/v1"},
		"http://100.101.102.103:11434/v1":      {true, "http://100.101.102.103:11434/v1"},
		"http://ollama:11434/v1":               {true, "http://ollama:11434/v1"},
		"https://10.0.0.5/v1":                  {false, "https://10.0.0.5/v1"},
	}
	for raw, cs := range ok {
		got, err := ValidaBaseURL(raw, cs.allowHTTP)
		require.NoError(t, err, raw)
		assert.Equal(t, cs.atteso, got, raw)
	}
	ko := map[string]struct {
		allowHTTP bool
		dice      string
	}{
		"http://localhost:11434/v1":            {false, "allow_http"},
		"http://203.0.113.10/v1":               {true, "loopback o reti private"},
		"http://8.8.8.8/v1":                    {true, "loopback o reti private"},
		"https://user:pw@api.openai.com/v1":    {false, "credenziali"},
		"https://key@api.openai.com/v1":        {false, "credenziali"},
		"https://api.openai.com/v1?x=1":        {false, "query"},
		"https://api.openai.com/v1?":           {false, "query"},
		"https://api.openai.com/v1#frag":       {false, "frammento"},
		"ftp://api.openai.com/v1":              {true, "https://"},
		"file:///etc/passwd":                   {true, "assoluta"},
		"api.openai.com/v1":                    {false, "assoluta"},
		"https://169.254.169.254/latest":       {false, "metadata"},
		"https://[fe80::1]/v1":                 {false, "link-local"},
		"https://0.0.0.0/v1":                   {false, "non valido"},
		"https://api.openai.com/v 1":           {false, "spazi"},
		"https://api.openai.com:99999/v1":      {false, "porta"},
		"":                                     {false, "vuoto"},
		"https://" + strings.Repeat("a", 2100): {false, "troppo lungo"},
	}
	for raw, cs := range ko {
		_, err := ValidaBaseURL(raw, cs.allowHTTP)
		require.Error(t, err, raw)
		assert.Contains(t, err.Error(), cs.dice, raw)
	}
}
