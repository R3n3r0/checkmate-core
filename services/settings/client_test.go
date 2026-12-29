package settings

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/plugins/netguard"
)

// endpointFinto risponde a GET /v1/models come OpenAI, se la chiave è giusta.
func endpointFinto(t *testing.T, chiave string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+chiave {
			w.WriteHeader(http.StatusUnauthorized)
			// Un endpoint che riporta la chiave ricevuta nell'errore.
			_, _ = io.WriteString(w, `{"error":{"message":"Incorrect API key provided: `+r.Header.Get("Authorization")[min(7, len(r.Header.Get("Authorization"))):]+`"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"gpt-4o-mini","object":"model"},{"id":"llama3.1","object":"model"}]}`)
	})
	mux.HandleFunc("/redirect/models", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v1/models", http.StatusFound)
	})
	mux.HandleFunc("/html/models", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html>ciao</html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestProva(t *testing.T) {
	t.Setenv(netguard.EnvBloccaPrivati, "")
	srv := endpointFinto(t, "sk-giusta-123456")
	ctx := context.Background()

	e := Prova(ctx, Risolta{BaseURL: srv.URL + "/v1", APIKey: "sk-giusta-123456", Model: "llama3.1", AllowHTTP: true})
	require.True(t, e.OK, e.Error)
	assert.Equal(t, 2, e.Models)
	require.NotNil(t, e.ModelFound)
	assert.True(t, *e.ModelFound)
	assert.Equal(t, srv.URL, e.Endpoint)

	e = Prova(ctx, Risolta{BaseURL: srv.URL + "/v1", APIKey: "sk-giusta-123456", Model: "inesistente"})
	require.True(t, e.OK)
	require.NotNil(t, e.ModelFound)
	assert.False(t, *e.ModelFound)
	assert.Contains(t, e.Warning, "inesistente")

	// Chiave sbagliata: l'endpoint la riporta, la risposta no.
	e = Prova(ctx, Risolta{BaseURL: srv.URL + "/v1", APIKey: "sk-sbagliata-999999"})
	require.False(t, e.OK)
	assert.Contains(t, e.Error, "HTTP 401")
	assert.Contains(t, e.Error, "chiave API rifiutata")
	assert.NotContains(t, e.Error, "sk-sbagliata-999999")
	assert.Contains(t, e.Error, "[redatto]")

	e = Prova(ctx, Risolta{BaseURL: srv.URL + "/sbagliato", APIKey: "k"})
	require.False(t, e.OK)
	assert.Contains(t, e.Error, "HTTP 404")

	// Redirect: non seguito (l'Authorization non va altrove).
	e = Prova(ctx, Risolta{BaseURL: srv.URL + "/redirect", APIKey: "sk-giusta-123456"})
	require.False(t, e.OK)
	assert.Contains(t, e.Error, "redirect")

	e = Prova(ctx, Risolta{BaseURL: srv.URL + "/html", APIKey: "k"})
	require.False(t, e.OK)
	assert.Contains(t, e.Error, "non come un'API OpenAI")

	// Server spento: errore di rete senza la URL completa.
	spento := httptest.NewServer(http.NotFoundHandler())
	base := spento.URL + "/v1/segreto"
	spento.Close()
	e = Prova(ctx, Risolta{BaseURL: base, APIKey: "k"})
	require.False(t, e.OK)
	assert.Contains(t, e.Error, "connessione fallita")
	assert.NotContains(t, e.Error, "segreto")
}

// Il client passa da netguard: con NETGUARD_BLOCK_PRIVATE anche il loopback
// è bloccato, e un endpoint http non raggiunge un IP pubblico nemmeno se il
// nome lo risolve.
func TestClientNetguard(t *testing.T) {
	srv := endpointFinto(t, "k")
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	_, err := ClientHTTP(srv.URL, 5*time.Second).Get(srv.URL + "/v1/models")
	require.Error(t, err)
	assert.True(t, errors.Is(err, netguard.ErrBloccato), err)

	t.Setenv(netguard.EnvBloccaPrivati, "")
	require.Error(t, soloPrivati("tcp4", "203.0.113.10:80", nil))
	require.Error(t, soloPrivati("tcp4", "169.254.169.254:80", nil))
	require.NoError(t, soloPrivati("tcp4", "127.0.0.1:11434", nil))
	require.NoError(t, soloPrivati("tcp4", "192.168.1.5:8000", nil))
	require.NoError(t, soloPrivati("tcp6", "[::1]:8000", nil))
}

// TestClientHTTPBloccaIPPubblico: con base http, il dialer deve rifiutare un
// IP pubblico al Control (prima della connessione, nessuna egress reale),
// tramite il hook Extra del DialerControllato. Prima del fix la restrizione
// era inerte perche' impostata su net.Dialer.Control, ignorato quando c'e'
// ControlContext.
func TestClientHTTPBloccaIPPubblico(t *testing.T) {
	c := ClientHTTP("http://endpoint-llm-interno", 0)
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatalf("transport inatteso: %T", c.Transport)
	}
	conn, err := tr.DialContext(context.Background(), "tcp", "8.8.8.8:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("atteso blocco verso un IP pubblico con base http")
	}
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("errore inatteso (atteso ErrBloccato): %v", err)
	}
}
