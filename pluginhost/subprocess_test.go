package pluginhost

import (
	"os"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
)

// TestSubprocessStartupTimeout verifica che il caricamento di un binario che non
// emette l'handshake del protocollo fallisca entro lo StartupTimeout invece di
// bloccarsi. Usiamo /bin/cat, che legge stdin e non scrive mai su stdout.
func TestSubprocessStartupTimeout(t *testing.T) {
	logger.InitLogger()
	const catPath = "/bin/cat"
	if _, err := os.Stat(catPath); err != nil {
		t.Skip("/bin/cat non disponibile")
	}

	start := time.Now()
	_, err := LoadSubprocessWithLimits(catPath, Limits{StartupTimeout: 500 * time.Millisecond})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("atteso errore di timeout per un binario senza handshake")
	}
	// Non deve restare bloccato ben oltre il timeout.
	if elapsed > 5*time.Second {
		t.Fatalf("il timeout non è stato rispettato: %s", elapsed)
	}
}
