package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"go-va-continous-scanner/plugincontract"
)

// regoleIncluse sono le regole scritte per checkmate (regole/checkmate.yaml).
//
//go:embed regole/checkmate.yaml
var regoleIncluse []byte

// Tetti di opengrep.
const (
	timeoutRegola  = 30 // secondi per file e regola
	jobsOpengrep   = 2
	memoriaMB      = 1500
	maxByteRegole  = 1 << 20
	maxCWE         = 5
	maxIDRegola    = 100
	fileRegoleIncl = "regole-checkmate.yaml"
)

// ArgomentiSAST costruisce la riga di comando di opengrep, lanciato nella
// cartella del run: le regole sono file locali (mai un nome del registry,
// mai "auto"), il bersaglio e' l'albero di HEAD.
func ArgomentiSAST(imp impostazioni, config []string, bersaglio string) []string {
	args := []string{"scan", "--json", "--quiet", "--disable-version-check", "--no-git-ignore",
		"--timeout", strconv.Itoa(timeoutRegola), "--jobs", strconv.Itoa(jobsOpengrep),
		"--max-memory", strconv.Itoa(memoriaMB), "--max-target-bytes", strconv.Itoa(imp.MaxFileKB << 10)}
	for _, c := range config {
		args = append(args, "--config", c)
	}
	if !imp.Soppressioni {
		// I commenti nosemgrep nel codice non valgono.
		args = append(args, "--disable-nosem")
	}
	return append(args, "--", bersaglio)
}

// eseguiSASTCmd e' sostituibile nei test.
var eseguiSASTCmd = func(ctx context.Context, dir string, args, env []string) ([]byte, []byte, error) {
	return eseguiLimitato(ctx, dir, "opengrep", args, env)
}

// ReportSAST e' la parte del JSON di opengrep (formato di semgrep) che serve.
type ReportSAST struct {
	Results []RisultatoSAST `json:"results"`
	Errors  []struct {
		Level string `json:"level"`
		Type  any    `json:"type"`
	} `json:"errors"`
}

// RisultatoSAST e' un risultato di una regola.
type RisultatoSAST struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
	} `json:"end"`
	Extra struct {
		Message  string         `json:"message"`
		Severity string         `json:"severity"`
		Metadata map[string]any `json:"metadata"`
	} `json:"extra"`
}

// eseguiSAST lancia opengrep sull'albero di HEAD. Ritorna anche il numero
// di errori non bloccanti del report (file non interpretati, timeout).
func eseguiSAST(ctx context.Context, lavoro string, m *Materializzato, imp impostazioni, asset string) (Esito, int, error) {
	config, cat, err := preparaRegole(lavoro, imp)
	if err != nil {
		return Esito{}, 0, err
	}
	head := filepath.Join(m.Dir, dirHead)
	if err := os.MkdirAll(head, 0o700); err != nil {
		return Esito{}, 0, err
	}
	bersaglio, err := filepath.Rel(lavoro, head)
	if err != nil {
		return Esito{}, 0, err
	}
	stdout, stderr, errExec := eseguiSASTCmd(ctx, lavoro, ArgomentiSAST(imp, config, filepath.ToSlash(bersaglio)), ambienteStrumenti(lavoro, imp))
	if errors.Is(errExec, errOutputTroppoGrande) {
		return Esito{}, 0, errExec
	}
	// Senza --error opengrep esce con 0 anche con risultati; 1 lo si accetta
	// lo stesso. Oltre (2 regole non valide, 3+ errori interni) l'analisi non
	// e' completa.
	var ee *exec.ExitError
	if errExec != nil && (!errors.As(errExec, &ee) || ee.ExitCode() > 1) {
		return Esito{}, 0, fmt.Errorf("opengrep non ha completato l'analisi: %v — %s", errExec, primaRiga(stderr))
	}
	var rep ReportSAST
	if err := json.Unmarshal(stdout, &rep); err != nil {
		return Esito{}, 0, fmt.Errorf("report di opengrep non interpretabile: %v", err)
	}
	return TraduciSAST(rep, m, cat, asset, filepath.ToSlash(bersaglio)), len(rep.Errors), nil
}

var gravitaSAST = map[string]plugincontract.Severity{
	"ERROR": plugincontract.SeverityHigh, "WARNING": plugincontract.SeverityMedium, "INFO": plugincontract.SeverityLow,
	"CRITICAL": plugincontract.SeverityCritical, "HIGH": plugincontract.SeverityHigh,
	"MEDIUM": plugincontract.SeverityMedium, "LOW": plugincontract.SeverityLow,
}
