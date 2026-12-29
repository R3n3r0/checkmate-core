package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/secretmask"
)

// versioneBetterleaks e' la versione nel rootfs (Dockerfile,
// BETTERLEAKS_VERSION): finisce in evidence come versione del ruleset,
// perche' un cambio di regole spieghi un cambio di finding.
const versioneBetterleaks = "1.10.1"

var rulesetBetterleaks = secretmask.Ruleset{Nome: "betterleaks", Versione: versioneBetterleaks}

// RisultatoBL e' la parte del report JSON di Betterleaks che serve. Secret
// e' il segreto in chiaro: resta in memoria, serve all'impronta.
type RisultatoBL struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	Match       string `json:"Match"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
}

// ArgomentiBL costruisce la riga di comando di Betterleaks. Il bersaglio e'
// "." con la cartella files/ come directory di lavoro: i percorsi del report
// restano relativi. Mai --validation (chiamerebbe le API dei provider con il
// segreto trovato) e mai --config o --unsafe-auto-load-config: valgono le
// regole del binario.
func ArgomentiBL(imp impostazioni, dirVuota string) []string {
	args := []string{"dir", "--report-format", "json", "--report-path", "-",
		"--no-banner", "--no-color", "--log-level", "error", "--exit-code", "0",
		"--max-target-megabytes", strconv.Itoa(max(1, imp.MaxFileKB>>10)), "--max-archive-depth", "0"}
	if !imp.Soppressioni {
		// I commenti gitleaks:allow nel codice non valgono, e il file di
		// ignore si cerca in una cartella vuota (i .gitleaksignore del
		// repository non sono stati scritti).
		args = append(args, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", dirVuota)
	}
	return append(args, "--", ".")
}

// eseguiBL e' sostituibile nei test.
var eseguiBL = func(ctx context.Context, dir string, args, env []string) ([]byte, []byte, error) {
	return eseguiLimitato(ctx, dir, "betterleaks", args, env)
}

// cercaSegreti lancia Betterleaks su tutti i file materializzati (HEAD e
// versioni precedenti) e traduce il report.
func cercaSegreti(ctx context.Context, lavoro string, m *Materializzato, imp impostazioni, asset string) (Esito, error) {
	vuota := filepath.Join(lavoro, "vuota")
	if err := os.MkdirAll(vuota, 0o700); err != nil {
		return Esito{}, err
	}
	stdout, stderr, err := eseguiBL(ctx, m.Dir, ArgomentiBL(imp, vuota), ambienteStrumenti(lavoro, imp))
	if err != nil {
		if errors.Is(err, errOutputTroppoGrande) {
			return Esito{}, err
		}
		// stderr di Betterleaks puo' citare il segreto (un log di debug):
		// non lo si riporta, solo la prima riga senza i valori trovati.
		return Esito{}, fmt.Errorf("Betterleaks non ha completato l'analisi: %v — %s", err, primaRiga(stderr))
	}
	ris, err := InterpretaBL(stdout)
	if err != nil {
		return Esito{}, fmt.Errorf("report di Betterleaks non interpretabile: %v", err)
	}
	return TraduciSegreti(ris, m, asset), nil
}

// InterpretaBL legge il report JSON: una lista, vuota o null se non c'e'
// nulla.
func InterpretaBL(out []byte) ([]RisultatoBL, error) {
	out = bytes.TrimSpace(out)
	if len(out) == 0 || string(out) == "null" {
		return nil, nil
	}
	var r []RisultatoBL
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, err
	}
	return r, nil
}

// relativo riporta un percorso del report alla forma delle Origini.
func relativo(dir, p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	if filepath.IsAbs(p) {
		if r, err := filepath.Rel(dir, filepath.FromSlash(p)); err == nil {
			p = filepath.ToSlash(r)
		}
	}
	return strings.TrimPrefix(p, "./")
}
