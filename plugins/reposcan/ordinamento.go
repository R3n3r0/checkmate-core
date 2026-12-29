package main

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// storiaPerSegreti: senza il controllo dei segreti la storia non serve.
func storiaPerSegreti(imp impostazioni) int {
	if !imp.segreti {
		return 1
	}
	return imp.Storia
}

// ordina mette prima i piu' gravi, poi per kind e key: stabile fra un run e
// l'altro, cosi' il tetto taglia sempre gli stessi.
func ordina(es *Esito) {
	ordine := make([]int, len(es.Finding))
	for i := range ordine {
		ordine[i] = i
	}
	sort.SliceStable(ordine, func(a, b int) bool {
		fa, fb := es.Finding[ordine[a]], es.Finding[ordine[b]]
		if fa.Severity.Rank() != fb.Severity.Rank() {
			return fa.Severity.Rank() > fb.Severity.Rank()
		}
		if fa.Kind != fb.Kind {
			return fa.Kind < fb.Kind
		}
		return fa.Key < fb.Key
	})
	fs := make([]plugincontract.Finding, len(ordine))
	rr := make([]map[string]any, len(ordine))
	for i, j := range ordine {
		fs[i], rr[i] = es.Finding[j], es.Righe[j]
	}
	es.Finding, es.Righe = fs, rr
}

// oscura toglie dal testo i segreti noti (il token): un errore di rete
// potrebbe citare la URL con le credenziali.
func oscura(s string, segreti []string) string {
	for _, x := range segreti {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "***")
		}
	}
	return s
}

// cercaComando e' sostituibile nei test.
var cercaComando = func(nome string) (string, error) { return execLookPath(nome) }

// verificaDirRegole controlla che la cartella delle regole esista e non sia
// enorme: e' un mount dell'operatore, ma un errore qui e' piu' chiaro di
// quello di opengrep.
func verificaDirRegole(d string) error {
	st, err := os.Stat(d)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("sast_rules_dir %s non esiste o non e' una cartella nel rootfs del plugin", d)
	}
	n := 0
	errStop := errors.New("stop")
	err = filepath.WalkDir(d, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e := strings.ToLower(path.Ext(p)); !de.IsDir() && (e == ".yaml" || e == ".yml") {
			n++
			if n > maxRegoleOperat {
				return errStop
			}
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return fmt.Errorf("sast_rules_dir contiene piu' di %d file di regole", maxRegoleOperat)
	}
	if err != nil {
		return fmt.Errorf("sast_rules_dir non leggibile: %v", err)
	}
	if n == 0 {
		return fmt.Errorf("sast_rules_dir %s non contiene file .yaml o .yml", d)
	}
	return nil
}
