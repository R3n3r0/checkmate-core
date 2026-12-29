package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/findingkit"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// --- esecuzione degli strumenti ---

var errOutputTroppoGrande = errors.New("output dello strumento oltre il limite")

// proxyChiuso e' un indirizzo dove nessuno ascolta: Betterleaks e opengrep
// non devono fare rete, e uno strumento che rispetta HTTP(S)_PROXY fallisce
// subito invece di uscire.
const proxyChiuso = "http://127.0.0.1:9"

// ambienteStrumenti e' l'ambiente di Betterleaks e opengrep: quello del
// plugin (gia' filtrato dall'host) senza token e senza variabili che
// cambierebbero le regole, con HOME e TMPDIR nella cartella del run.
func ambienteStrumenti(lavoro string, imp impostazioni) []string {
	var env []string
	for _, e := range os.Environ() {
		nome, _, _ := strings.Cut(e, "=")
		su := strings.ToUpper(nome)
		switch {
		case nome == imp.TokenEnv && imp.TokenEnv != "",
			strings.HasSuffix(su, "_TOKEN"), strings.Contains(su, "PROXY"),
			strings.HasPrefix(su, "BETTERLEAKS_"), strings.HasPrefix(su, "GITLEAKS_"),
			strings.HasPrefix(su, "SEMGREP_"), strings.HasPrefix(su, "OPENGREP_"),
			su == "HOME", su == "TMPDIR", su == "XDG_CONFIG_HOME", su == "XDG_CACHE_HOME":
			continue
		}
		env = append(env, e)
	}
	home := filepath.Join(lavoro, "home")
	tmp := filepath.Join(lavoro, "tmp")
	_ = os.MkdirAll(home, 0o700)
	_ = os.MkdirAll(tmp, 0o700)
	return append(env, "HOME="+home, "TMPDIR="+tmp, "XDG_CONFIG_HOME="+home, "XDG_CACHE_HOME="+filepath.Join(home, ".cache"),
		"HTTP_PROXY="+proxyChiuso, "HTTPS_PROXY="+proxyChiuso, "http_proxy="+proxyChiuso, "https_proxy="+proxyChiuso,
		"NO_PROXY=", "SEMGREP_ENABLE_VERSION_CHECK=0", "SEMGREP_SEND_METRICS=off")
}

// eseguiLimitato esegue il comando in dir tenendo al massimo maxStdout byte
// di stdout.
func eseguiLimitato(ctx context.Context, dir, nome string, args, env []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, nome, args...)
	cmd.Dir = dir
	cmd.Env = env
	stdout := &bufferLimitato{max: maxStdout, alSuperamento: cancel}
	stderr := &bufferLimitato{max: maxStderr, scarta: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if stdout.superato {
		return nil, stderr.buf.Bytes(), fmt.Errorf("%w di %d MiB: restringi con exclude_paths o history_depth", errOutputTroppoGrande, maxStdout>>20)
	}
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

type bufferLimitato struct {
	buf           bytes.Buffer
	max           int
	scarta        bool
	superato      bool
	alSuperamento func()
}

func (b *bufferLimitato) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) <= b.max {
		return b.buf.Write(p)
	}
	if b.scarta {
		b.buf.Write(p[:b.max-b.buf.Len()])
		return len(p), nil
	}
	if !b.superato {
		b.superato = true
		if b.alSuperamento != nil {
			b.alSuperamento()
		}
	}
	return 0, errOutputTroppoGrande
}

// primaRiga ritorna la prima riga di stderr con un errore, senza valori:
// gli strumenti stampano a volte il contenuto analizzato, e qui non si sa
// cosa sia segreto.
func primaRiga(b []byte) string {
	righe := strings.Split(strings.TrimSpace(string(b)), "\n")
	scelta := ""
	for _, r := range righe {
		l := strings.ToLower(r)
		if strings.Contains(l, "error") || strings.Contains(l, "fatal") {
			scelta = r
			break
		}
	}
	if scelta == "" && len(righe) > 0 {
		scelta = righe[0]
	}
	return findingkit.Tronca(strings.TrimSpace(scelta), 200)
}
