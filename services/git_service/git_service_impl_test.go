package git_service

import (
	"errors"
	"testing"

	"go-va-continous-scanner/plugins/netguard"
)

// TestCloneBloccaMetadata verifica che il clone passi da netguard: un
// install-repo verso l'endpoint dei metadata cloud fallisce alla connessione.
func TestCloneBloccaMetadata(t *testing.T) {
	g := GitServiceImpl{BaseLocalPath: t.TempDir()}
	_, err := g.CloneByBranch("http://169.254.169.254/repo.git", "main")
	if !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("clone verso i metadata: err=%v, atteso netguard.ErrBloccato", err)
	}
}
