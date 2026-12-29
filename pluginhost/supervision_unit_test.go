//go:build unix

package pluginhost

import (
	"bufio"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
)

func TestSanitizeLog(t *testing.T) {
	casi := map[string]string{
		"normale\tcon tab":           "normale\tcon tab",
		"falso\n[ERROR] iniettato":   `falso\x0a[ERROR] iniettato`,
		"ritorno\rcarrello":          `ritorno\x0dcarrello`,
		"\x1b[31mrosso\x1b[0m":       `\x1b[31mrosso\x1b[0m`,
		"bidi\u202eolleh":            `bidi\u202eolleh`,
		"byte non valido \xff":       "byte non valido �",
		"accentate àèì restano così": "accentate àèì restano così",
	}
	for in, want := range casi {
		if got := sanitizeLog(in); got != want {
			t.Errorf("sanitizeLog(%q) = %q, atteso %q", in, got, want)
		}
	}
}

func TestReadMessage(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader(strings.Repeat("a", 100)+"\n"+strings.Repeat("b", 5000)+"\n"), 16)
	line, err := readMessage(br, 1000)
	if err != nil || len(line) != 101 {
		t.Fatalf("riga entro il limite: len=%d err=%v", len(line), err)
	}
	if _, err := readMessage(br, 1000); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("atteso ErrMessageTooLarge, ottenuto %v", err)
	}
}

// TestRlimitApplicati verifica che descrittori e dimensione dei file siano
// limitati, sia con prlimit (senza rootfs) sia dal trampolino (con rootfs).
func TestRlimitApplicati(t *testing.T) {
	logger.InitLogger()
	if runtime.GOOS != "linux" {
		t.Skip("rlimit applicati solo su Linux")
	}
	bin := buildTestPlugin(t, misbehavingPluginSource)

	check := func(t *testing.T, limits Limits) {
		r, err := LoadSubprocessWithLimits(bin, limits)
		if err != nil {
			t.Fatalf("avvio: %v", err)
		}
		defer r.Close()
		out, err := callMode(r, 20*time.Second, "limits")
		if err != nil {
			t.Fatalf("esecuzione: %v", err)
		}
		if got := uint64(out.Data["nofile"].(float64)); got != uint64(limits.MaxOpenFiles) {
			t.Errorf("RLIMIT_NOFILE = %d, atteso %d", got, limits.MaxOpenFiles)
		}
		if got := uint64(out.Data["nofile_cur"].(float64)); got != uint64(limits.MaxOpenFiles) {
			t.Errorf("RLIMIT_NOFILE soft = %d, atteso %d", got, limits.MaxOpenFiles)
		}
		if got := uint64(out.Data["fsize"].(float64)); got != uint64(limits.MaxFileSizeMB)<<20 {
			t.Errorf("RLIMIT_FSIZE = %d, atteso %d", got, uint64(limits.MaxFileSizeMB)<<20)
		}
	}

	t.Run("senza rootfs", func(t *testing.T) { check(t, testLimits()) })
	t.Run("con rootfs", func(t *testing.T) {
		requireIsolation(t)
		limits := testLimits()
		limits.RootDir = t.TempDir()
		if err := os.Chmod(limits.RootDir, 0o755); err != nil {
			t.Fatal(err)
		}
		check(t, limits)
	})
}
