package settings

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/logger"
)

func chiaveEnv(b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(b), 32)))
}

func TestCifraturaAndataRitorno(t *testing.T) {
	c := NuovoCifratore(chiaveEnv('a'), "")
	enc, err := c.Cifra("sk-segreto-1234", aadAPIKey)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(enc, prefissoCifrato))
	assert.NotContains(t, enc, "sk-segreto")

	pt, err := c.Decifra(enc, aadAPIKey)
	require.NoError(t, err)
	assert.Equal(t, "sk-segreto-1234", pt)

	// Nonce casuale: lo stesso segreto non dà lo stesso testo cifrato.
	enc2, err := c.Cifra("sk-segreto-1234", aadAPIKey)
	require.NoError(t, err)
	assert.NotEqual(t, enc, enc2)

	// Legato all'uso: con un altro AAD non si decifra.
	_, err = c.Decifra(enc, "altro")
	require.Error(t, err)

	// Con un'altra chiave nemmeno, e l'errore non riporta il segreto.
	_, err = NuovoCifratore(chiaveEnv('b'), "").Decifra(enc, aadAPIKey)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "sk-segreto")

	// Testo cifrato manomesso.
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, prefissoCifrato))
	raw[len(raw)-1] ^= 1
	_, err = c.Decifra(prefissoCifrato+base64.StdEncoding.EncodeToString(raw), aadAPIKey)
	require.Error(t, err)
}

func TestChiaveAmbienteNonValida(t *testing.T) {
	for _, v := range []string{"corta", base64.StdEncoding.EncodeToString([]byte("solo16bytes-1234")), "%%%"} {
		c := NuovoCifratore(v, "")
		require.Error(t, c.VerificaAmbiente(), v)
		_, err := c.Cifra("x", aadAPIKey)
		require.Error(t, err)
	}
	require.NoError(t, NuovoCifratore("", "").VerificaAmbiente(), "senza variabile non c'è nulla da verificare")
	// Base64 URL-safe senza padding è accettato.
	k := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\xfb", 32)))
	require.NoError(t, NuovoCifratore(k, "").VerificaAmbiente())
}

// Senza CHECKMATE_SECRET_KEY la chiave nasce in secret.key con permessi
// 0600 al primo segreto da cifrare, e un file esistente non si sovrascrive.
func TestFileChiave(t *testing.T) {
	logger.InitLogger()
	dir := t.TempDir()
	path := filepath.Join(dir, "dati", NomeFileChiave)

	// Decifrare senza chiave non la genera.
	c := NuovoCifratore("", path)
	_, err := c.Decifra(prefissoCifrato+base64.StdEncoding.EncodeToString(make([]byte, 40)), aadAPIKey)
	require.ErrorIs(t, err, ErrChiaveMancante)
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "decifrare non deve creare il file")

	enc, err := c.Cifra("sk-1", aadAPIKey)
	require.NoError(t, err)
	st, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	}
	prima, err := os.ReadFile(path)
	require.NoError(t, err)

	// Un secondo cifratore (un riavvio) legge lo stesso file, non lo riscrive.
	c2 := NuovoCifratore("", path)
	pt, err := c2.Decifra(enc, aadAPIKey)
	require.NoError(t, err)
	assert.Equal(t, "sk-1", pt)
	_, err = c2.Cifra("sk-2", aadAPIKey)
	require.NoError(t, err)
	dopo, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, prima, dopo, "secret.key non va mai sovrascritto")

	// Un file illeggibile non viene sostituito: l'errore resta.
	rotto := filepath.Join(dir, "rotto.key")
	require.NoError(t, os.WriteFile(rotto, []byte("non-base64!"), 0o600))
	_, err = NuovoCifratore("", rotto).Cifra("x", aadAPIKey)
	require.Error(t, err)
	b, _ := os.ReadFile(rotto)
	assert.Equal(t, "non-base64!", string(b))
}

// La variabile d'ambiente vince sul file, che non viene creato.
func TestChiaveAmbienteVinceSulFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), NomeFileChiave)
	c := NuovoCifratore(chiaveEnv('z'), path)
	_, err := c.Cifra("x", aadAPIKey)
	require.NoError(t, err)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))
	assert.Equal(t, "env", c.FonteChiave())
	assert.Empty(t, c.FileChiave())
}
