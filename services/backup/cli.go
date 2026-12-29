package backup

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// Comandi sono i sottocomandi del binario gestiti da questo package.
var Comandi = map[string]bool{"backup": true, "restore": true}

// CLI esegue "backup" o "restore" con gli argomenti dopo il nome del
// sottocomando e ritorna il codice d'uscita. connetti apre il database (la
// stessa configurazione del server: DB_TYPE, DB_NAME...): viene chiamata solo
// dopo aver validato gli argomenti, così un errore di sintassi non tocca il
// database.
//
//	checkmate backup  --out FILE [--runs] [--audit]
//	checkmate restore --in FILE [--force]
//
// FILE "-" è lo standard output (backup) o lo standard input (restore).
func CLI(ctx context.Context, comando string, args []string, connetti func() *gorm.DB, stdin io.Reader, stdout, stderr io.Writer) int {
	// Il logger di GORM scrive sullo standard output, che può essere il
	// backup stesso: qui va sullo standard error, e solo per avvisi ed errori.
	apri := func() *gorm.DB {
		return connetti().Session(&gorm.Session{Logger: gormlogger.New(log.New(stderr, "", log.LstdFlags),
			gormlogger.Config{LogLevel: gormlogger.Warn, SlowThreshold: time.Minute, IgnoreRecordNotFoundError: true})})
	}
	switch comando {
	case "backup":
		fs := flag.NewFlagSet("backup", flag.ContinueOnError)
		fs.SetOutput(stderr)
		out := fs.String("out", "", "file del backup (.jsonl.gz); - per lo standard output")
		run := fs.Bool("runs", false, "includi lo storico dei run (workflow_runs, node_runs)")
		audit := fs.Bool("audit", false, "includi l'audit log")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if *out == "" || fs.NArg() > 0 {
			fmt.Fprintln(stderr, "uso: checkmate backup --out FILE [--runs] [--audit]")
			return 2
		}
		rie, err := backupSuFile(ctx, apri(), *out, Opzioni{Run: *run, Audit: *audit}, stdout)
		if err != nil {
			fmt.Fprintln(stderr, "backup fallito:", err)
			return 1
		}
		if *out != "-" {
			fmt.Fprintf(stdout, "backup scritto in %s: %d righe in %d tabelle\n", *out, rie.Totale(), len(rie.Tabelle))
		}
		return 0

	case "restore":
		fs := flag.NewFlagSet("restore", flag.ContinueOnError)
		fs.SetOutput(stderr)
		in := fs.String("in", "", "file del backup; - per lo standard input")
		forza := fs.Bool("force", false, "sostituisci i dati di un database non vuoto")
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if *in == "" || fs.NArg() > 0 {
			fmt.Fprintln(stderr, "uso: checkmate restore --in FILE [--force]")
			return 2
		}
		var r io.Reader = stdin
		if *in != "-" {
			f, err := os.Open(*in)
			if err != nil {
				fmt.Fprintln(stderr, "restore fallito:", err)
				return 1
			}
			defer f.Close()
			r = f
		}
		rie, err := Ripristina(ctx, apri(), r, OpzioniRipristino{Forza: *forza})
		if err != nil {
			fmt.Fprintln(stderr, "restore fallito:", err)
			if errors.Is(err, ErrNonVuoto) {
				return 3
			}
			return 1
		}
		fmt.Fprintf(stdout, "ripristino completato: %d righe in %d tabelle\n", rie.Totale(), len(rie.Tabelle))
		for _, t := range rie.Tabelle {
			fmt.Fprintf(stdout, "  %-18s %d\n", t, rie.Righe[t])
		}
		return 0
	}
	fmt.Fprintf(stderr, "comando sconosciuto %q\n", comando)
	return 2
}

// backupSuFile scrive il backup in un file temporaneo nella stessa directory
// e lo rinomina solo a export riuscito: un errore a metà non lascia un file
// troncato col nome giusto. Il file è leggibile solo dal proprietario: dentro
// ci sono i finding e i segreti cifrati.
func backupSuFile(ctx context.Context, db *gorm.DB, percorso string, op Opzioni, stdout io.Writer) (Riepilogo, error) {
	if percorso == "-" {
		return Esporta(ctx, db, stdout, op)
	}
	tmp, err := os.CreateTemp(filepath.Dir(percorso), ".checkmate-backup-*")
	if err != nil {
		return Riepilogo{}, err
	}
	defer os.Remove(tmp.Name()) // no-op dopo il rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return Riepilogo{}, err
	}
	rie, err := Esporta(ctx, db, tmp, op)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return rie, err
	}
	return rie, os.Rename(tmp.Name(), percorso)
}
