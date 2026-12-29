package plugins

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/file_manager"
)

// TestValidateRepoURL verifica che install-repo accetti di default solo
// https:// senza credenziali, e i percorsi locali solo se abilitati.
func TestValidateRepoURL(t *testing.T) {
	casi := []struct {
		url        string
		allowLocal bool
		ok         bool
	}{
		{"https://github.com/org/plugin.git", false, true},
		{"HTTPS://github.com/org/plugin", false, true},
		{"http://github.com/org/plugin.git", false, false},
		{"ssh://git@github.com/org/plugin.git", false, false},
		{"git@github.com:org/plugin.git", false, false},
		{"git://github.com/org/plugin.git", false, false},
		{"https://token@github.com/org/plugin.git", false, false},
		{"https://user:pass@github.com/org/plugin.git", false, false},
		{"https:///senza-host", false, false},
		{"/srv/repo", false, false},
		{"file:///srv/repo", false, false},
		{"repo-relativo", false, false},
		{"/srv/repo", true, true},
		{"file:///srv/repo", true, true},
		{"repo-relativo", true, false},
		{"ssh://git@github.com/org/plugin.git", true, false},
	}
	for _, c := range casi {
		err := validateRepoURL(c.url, c.allowLocal)
		if (err == nil) != c.ok {
			t.Errorf("%q (allowLocal=%v): atteso ok=%v, errore %v", c.url, c.allowLocal, c.ok, err)
		}
		if err != nil && strings.Contains(err.Error(), "pass") {
			t.Errorf("%q: l'errore riporta le credenziali: %v", c.url, err)
		}
	}
}

func TestRedactURL(t *testing.T) {
	got := redactURL("https://user:segreto@github.com/org/x.git")
	if strings.Contains(got, "segreto") || strings.Contains(got, "user") {
		t.Fatalf("credenziali non rimosse: %s", got)
	}
	if got := redactURL("https://github.com/org/x.git"); got != "https://github.com/org/x.git" {
		t.Fatalf("URL senza credenziali alterato: %s", got)
	}
}

// TestBuildEnvNonPassaSegreti verifica che go build non erediti l'ambiente
// dell'host, dove stanno le credenziali di DB, MinIO e LLM.
func TestBuildEnvNonPassaSegreti(t *testing.T) {
	t.Setenv("DB_PASSWORD", "segreto-db")
	t.Setenv("MINIO_SECRET_KEY", "segreto-minio")
	t.Setenv("GOPROXY", "https://proxy.example.com")
	t.Setenv("CGO_ENABLED", "1")

	env := buildEnv("/cache")
	joined := strings.Join(env, "\n")
	for _, segreto := range []string{"segreto-db", "segreto-minio", "DB_PASSWORD", "MINIO_SECRET_KEY"} {
		if strings.Contains(joined, segreto) {
			t.Fatalf("l'ambiente di build contiene %q", segreto)
		}
	}
	for _, atteso := range []string{"GOPROXY=https://proxy.example.com", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "HOME=/cache", "GOWORK=off"} {
		found := false
		for _, kv := range env {
			if kv == atteso {
				found = true
			}
		}
		if !found {
			t.Errorf("manca %q nell'ambiente di build", atteso)
		}
	}
	for _, kv := range env {
		if kv == "CGO_ENABLED=1" {
			t.Fatal("CGO_ENABLED dell'host non deve passare")
		}
	}
}

// TestRejectSymlinks verifica che un clone con link simbolici venga rifiutato.
func TestRejectSymlinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rejectSymlinks(dir); err != nil {
		t.Fatalf("repository senza link rifiutato: %v", err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "pkg", "go.mod")); err != nil {
		t.Skipf("symlink non disponibili: %v", err)
	}
	if err := rejectSymlinks(dir); err == nil {
		t.Fatal("repository con link simbolico accettato")
	}
}

// countingGit è un git service finto che conta i clone richiesti.
type countingGit struct{ clones int }

func (g *countingGit) CloneByTag(string, string) (string, error) {
	g.clones++
	return "", os.ErrNotExist
}
func (g *countingGit) CloneByBranch(string, string) (string, error) {
	g.clones++
	return "", os.ErrNotExist
}
func (g *countingGit) RemoveRepoPath(string) error { return nil }

// TestInstallFromRepoSemaforo verifica che, con tutte le build occupate, una
// nuova installazione attenda e non cloni nulla finché non si libera un posto.
func TestInstallFromRepoSemaforo(t *testing.T) {
	git := &countingGit{}
	svc := NewService(memDB(t), pluginhost.NewRegistry(), t.TempDir()).
		WithAllowUnsandboxed(true).
		WithSource(git, file_manager.NewLocalFileServiceImpl(t.TempDir()))

	for range cap(svc.buildSem) {
		svc.buildSem <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	opts := RepoInstallOptions{RepoURL: "https://example.com/org/plugin.git", Tag: "v1"}
	if _, err := svc.InstallFromRepo(ctx, opts); err == nil {
		t.Fatal("con le build occupate l'installazione doveva attendere e scadere")
	}
	if git.clones != 0 {
		t.Fatalf("clone eseguito senza un posto libero (%d)", git.clones)
	}

	// Liberato un posto si procede (e qui il clone finto fallisce).
	<-svc.buildSem
	_, err := svc.InstallFromRepo(context.Background(), opts)
	if err == nil || git.clones != 1 {
		t.Fatalf("atteso un clone dopo aver liberato il semaforo: clones=%d err=%v", git.clones, err)
	}
	if len(svc.buildSem) != cap(svc.buildSem)-1 {
		t.Fatal("il posto nel semaforo non è stato restituito")
	}
}

func TestCheckLocalReplaces(t *testing.T) {
	cases := []struct {
		name    string
		replace string
		modSub  string // sottodirectory del modulo nel clone
		wantErr bool
	}{
		{"nessun replace", "", "", false},
		{"verso un altro modulo", "replace example.com/a => example.com/b v1.0.0", "", false},
		{"dentro il clone", "replace example.com/a => ./lib", "", false},
		{"dal sottomodulo alla radice del clone", "replace example.com/a => ../lib", "sub", false},
		{"fuori dal clone", "replace example.com/a => ../outside", "", true},
		{"fuori dal clone dal sottomodulo", "replace example.com/a => ../../outside", "sub", true},
		{"percorso assoluto", "replace example.com/a => /etc", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			modDir := filepath.Join(repo, tc.modSub)
			if err := os.MkdirAll(modDir, 0o755); err != nil {
				t.Fatal(err)
			}
			gomod := "module example.com/p\n\ngo 1.22\n\n" + tc.replace + "\n"
			if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(gomod), 0o644); err != nil {
				t.Fatal(err)
			}
			err := checkLocalReplaces(repo, modDir)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, atteso errore=%v", err, tc.wantErr)
			}
		})
	}
}
