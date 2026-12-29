package conoscenza

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSanitizzaSegreti: Sanitizza redige i valori di segreto riconoscibili, così
// nessun segreto finisce indicizzato né verso l'endpoint di embeddings.
func TestSanitizzaSegreti(t *testing.T) {
	casi := []struct {
		nome, in string
		fuori    string // sottostringa che NON deve restare
	}{
		{"coppia api_key", "api_key = sk-verysecretvalue123456", "sk-verysecretvalue123456"},
		{"coppia password", "password: hunter2supersegreta", "hunter2supersegreta"},
		{"authorization bearer", "Authorization: Bearer abcdef0123456789token", "abcdef0123456789token"},
		{"token AWS", "chiave AKIAIOSFODNN7EXAMPLE nel log", "AKIAIOSFODNN7EXAMPLE"},
		{"token github", "usa gho_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345 per clonare", "gho_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"},
		{"jwt", "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.abcDEF123456", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			out := Sanitizza(c.in)
			require.NotContains(t, out, c.fuori, "il segreto non deve restare nel testo")
			require.Contains(t, out, redatto)
		})
	}
}

// TestSanitizzaPEM: una chiave privata PEM viene redatta per intero.
func TestSanitizzaPEM(t *testing.T) {
	pem := "prima\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34\n-----END RSA PRIVATE KEY-----\ndopo"
	out := Sanitizza(pem)
	require.NotContains(t, out, "MIIBOgIBAAJBAKj34")
	require.NotContains(t, out, "PRIVATE KEY")
	require.Contains(t, out, "prima")
	require.Contains(t, out, "dopo")
}

// TestSanitizzaControlloESpazi: i caratteri di controllo spariscono e gli spazi
// (newline, tab, spazi multipli) si comprimono in uno solo.
func TestSanitizzaControlloESpazi(t *testing.T) {
	out := Sanitizza("riga1\n\triga2   con\x00spazi\r\n  fine")
	require.Equal(t, "riga1 riga2 con spazi fine", out)
}

// TestSanitizzaTroncamento: oltre maxTestoIndicizzato il testo si tronca con
// un'ellissi; sotto resta intatto.
func TestSanitizzaTroncamento(t *testing.T) {
	lungo := strings.Repeat("a", maxTestoIndicizzato+500)
	out := Sanitizza(lungo)
	require.True(t, strings.HasSuffix(out, "…"))
	require.LessOrEqual(t, len([]rune(out)), maxTestoIndicizzato+1) // +1 per l'ellissi

	corto := "testo breve"
	require.Equal(t, corto, Sanitizza(corto))
}

// TestConfigAttivo: il vettoriale è OFF senza endpoint, ON con endpoint.
func TestConfigAttivo(t *testing.T) {
	require.False(t, Config{}.Attivo())
	require.False(t, Config{Endpoint: "   "}.Attivo())
	require.True(t, Config{Endpoint: "https://embeddings.interno/v1"}.Attivo())
	require.Equal(t, "sconosciuto", Config{}.VersioneModello())
	require.Equal(t, "text-embedding-3-small", Config{Modello: "text-embedding-3-small"}.VersioneModello())
}
