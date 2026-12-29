package pluginhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
)

// TestRequiresSoddisfattoDalRootfs verifica che una dipendenza di sistema
// presente nel rootfs soddisfi il requisito dichiarato nel manifest.
func TestRequiresSoddisfattoDalRootfs(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)
	rootDir := t.TempDir()

	// La dipendenza vive nel rootfs del plugin, non sull'host.
	binDir := filepath.Join(rootDir, "usr", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "strumento-finto"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("dipendenza: %v", err)
	}

	limits := DefaultLimits()
	limits.RootDir = rootDir

	t.Setenv("PLUGIN_ENV_ALLOW", "PROBE_REQUIRES")
	t.Setenv("PROBE_REQUIRES", "strumento-finto")
	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("il requisito era soddisfatto dal rootfs ma il caricamento è fallito: %v", err)
	}
	defer runner.Close()

	if got := runner.Manifest().Requires; len(got) != 1 || got[0] != "strumento-finto" {
		t.Fatalf("Requires non riportato nel manifest: %v", got)
	}
}

// TestRequiresMancanteBloccaIlCaricamento verifica che un plugin che dichiara
// dipendenze non presenti nel rootfs venga rifiutato con un errore parlante,
// invece di partire e fallire a metà scansione usando i binari dell'host.
func TestRequiresMancanteBloccaIlCaricamento(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)
	limits := DefaultLimits()
	limits.RootDir = t.TempDir() // rootfs vuoto

	t.Setenv("PLUGIN_ENV_ALLOW", "PROBE_REQUIRES")
	t.Setenv("PROBE_REQUIRES", "nmap")
	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err == nil {
		runner.Close()
		t.Fatal("un plugin con dipendenze mancanti non doveva essere caricato")
	}

	var missingErr *MissingRequirementsError
	if !asMissingRequirements(err, &missingErr) {
		t.Fatalf("errore inatteso: %v", err)
	}
	if len(missingErr.Missing) != 1 || missingErr.Missing[0] != "nmap" {
		t.Fatalf("dipendenza mancante non riportata: %v", missingErr.Missing)
	}
}

// TestRequiresSenzaRootfsRifiutato verifica che, senza rootfs, un plugin con
// dipendenze dichiarate non venga caricato: altrimenti userebbe i binari
// dell'host, cioè esattamente ciò che l'isolamento deve evitare.
func TestRequiresSenzaRootfsRifiutato(t *testing.T) {
	logger.InitLogger()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}

	binPath := buildRootfsProbe(t)

	// Un comando che sull'host esiste di sicuro: senza rootfs deve comunque
	// essere considerato mancante.
	t.Setenv("PLUGIN_ENV_ALLOW", "PROBE_REQUIRES")
	t.Setenv("PROBE_REQUIRES", "sh")
	runner, err := LoadSubprocessWithLimits(binPath, DefaultLimits())
	if err == nil {
		runner.Close()
		t.Fatal("senza rootfs un plugin con Requires non doveva essere caricato")
	}
	var missingErr *MissingRequirementsError
	if !asMissingRequirements(err, &missingErr) {
		t.Fatalf("errore inatteso: %v", err)
	}
}

// TestSenzaRequiresNessunaRegressione verifica che un plugin che non dichiara
// dipendenze continui a caricarsi senza rootfs, come prima.
func TestSenzaRequiresNessunaRegressione(t *testing.T) {
	logger.InitLogger()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}

	binPath := buildRootfsProbe(t)
	runner, err := LoadSubprocessWithLimits(binPath, DefaultLimits())
	if err != nil {
		t.Fatalf("un plugin senza Requires deve caricarsi come prima: %v", err)
	}
	defer runner.Close()

	if runner.Manifest().Name != "rootfs-probe" {
		t.Fatalf("manifest inatteso: %q", runner.Manifest().Name)
	}
}

// TestMissingRequirements copre la risoluzione dei requisiti nel rootfs senza
// avviare processi.
func TestMissingRequirements(t *testing.T) {
	rootDir := t.TempDir()
	binDir := filepath.Join(rootDir, "usr", "local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "presente"), []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	// File non eseguibile: non soddisfa il requisito.
	if err := os.WriteFile(filepath.Join(binDir, "non-eseguibile"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}

	casi := []struct {
		nome     string
		rootDir  string
		requires []string
		mancanti int
	}{
		{"presente ed eseguibile", rootDir, []string{"presente"}, 0},
		{"assente", rootDir, []string{"assente"}, 1},
		{"presente ma non eseguibile", rootDir, []string{"non-eseguibile"}, 1},
		{"senza rootfs tutto manca", "", []string{"presente"}, 1},
		// Un requisito non deve poter risalire fuori dal rootfs.
		{"tentativo di evasione", rootDir, []string{"../../bin/sh"}, 1},
		{"elenco vuoto", rootDir, nil, 0},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			if got := MissingRequirements(c.rootDir, c.requires); len(got) != c.mancanti {
				t.Fatalf("attesi %d mancanti, ottenuti %v", c.mancanti, got)
			}
		})
	}
}

// TestRootDirFor verifica la risoluzione del rootfs e che un entryID non possa
// portare fuori dalla directory delle dipendenze.
func TestRootDirFor(t *testing.T) {
	depsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(depsDir, "strumenti"), 0o755); err != nil {
		t.Fatal(err)
	}

	if got := RootDirFor(depsDir, "strumenti"); got == "" {
		t.Error("un rootfs esistente deve essere risolto")
	}
	if got := RootDirFor(depsDir, "inesistente"); got != "" {
		t.Errorf("un rootfs inesistente non deve essere risolto: %q", got)
	}
	if got := RootDirFor("", "strumenti"); got != "" {
		t.Error("senza deps dir non ci sono rootfs")
	}
	// Un percorso di evasione non deve risolvere fuori da depsDir.
	if got := RootDirFor(depsDir, "../../etc"); got != "" {
		t.Errorf("un entryID di evasione non deve risolvere: %q", got)
	}

	// "." e ".." esistono sempre come directory: prima della validazione
	// "." risolveva alla deps dir intera, cioè al rootfs di tutti i plugin.
	if err := os.MkdirAll(filepath.Join(depsDir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, nome := range []string{"", ".", "..", "a/b", `a\b`, ".nascosto", "-x", "a b", "strumenti/"} {
		if got := RootDirFor(depsDir, nome); got != "" {
			t.Errorf("nome rootfs %q non valido ma risolto in %q", nome, got)
		}
		if ValidRootfsName(nome) {
			t.Errorf("nome rootfs %q accettato dalla validazione", nome)
		}
	}
	for _, nome := range []string{"strumenti", "nmap-scan", "demo@subprocess", "v1.2_x"} {
		if !ValidRootfsName(nome) {
			t.Errorf("nome rootfs %q valido ma rifiutato", nome)
		}
	}
}
