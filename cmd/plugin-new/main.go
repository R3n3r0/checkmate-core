// plugin-new genera lo scheletro di un plugin per checkmate.
//
// Uso:
//
//	go run ./cmd/plugin-new -name my-check -category scan [-dir plugins/my_check] [-findings]
//
// Crea nella directory indicata:
//
//   - main.go: manifest, config con il suo JSON Schema, Execute con
//     validazione degli input e, con -findings, l'uscita "findings";
//   - main_test.go: test di Execute e del manifest, compreso il passaggio
//     per JSON che il runtime subprocess applica ai dati;
//   - README.md: come compilarlo, provarlo e installarlo.
//
// Non sovrascrive mai un file esistente: ogni file viene creato con O_EXCL.
// La guida completa è in docs/plugin-dev/.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	var o options
	flag.StringVar(&o.Name, "name", "", "nome del plugin in kebab-case (es. my-check)")
	flag.StringVar(&o.Category, "category", "", "categoria: "+strings.Join(categories, ", "))
	flag.StringVar(&o.Dir, "dir", "", "directory da creare (default plugins/<nome con _ al posto di ->)")
	flag.BoolVar(&o.Findings, "findings", false, "aggiunge l'uscita \"findings\" con un finding d'esempio")
	flag.StringVar(&o.Module, "module", "go-va-continous-scanner", "percorso del modulo che contiene plugincontract")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "uso: go run ./cmd/plugin-new -name <nome> -category <categoria> [-dir <dir>] [-findings]")
		flag.PrintDefaults()
	}
	flag.Parse()

	files, err := generate(o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "plugin-new: %v\n", err)
		os.Exit(1)
	}
	for _, f := range files {
		fmt.Println("creato", f)
	}
	printNextSteps(os.Stdout, o)
}

func printNextSteps(w io.Writer, o options) {
	dir := filepath.ToSlash(o.Dir)
	bin := strings.ReplaceAll(o.Name, "-", "_")
	fmt.Fprintf(w, `
Prossimi passi:
  1. scrivi la logica in %[1]s/main.go (cerca TODO)
  2. go test ./%[1]s
  3. CGO_ENABLED=0 go build -o plugins/bin/%[2]s ./%[1]s
  4. make run: il plugin compare in GET /api/plugins come %[3]s@subprocess
  5. per installarlo su un altro host: docs/plugin-dev/07-packaging.md
`, dir, bin, o.Name)
}
