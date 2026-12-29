// package_inventory enumera i pacchetti di sistema installati, con le rispettive
// versioni. È la base dell'analisi delle vulnerabilità: sapere quale versione di
// quale pacchetto è presente è ciò che permette, a valle, di confrontarla con i
// CVE noti.
//
// Il plugin è di sola lettura. Non installa e non rimuove pacchetti: farlo su
// richiesta di un plugin significherebbe permettere a codice di terze parti,
// installabile a runtime, di modificare il sistema che lo ospita — esattamente
// ciò da cui l'esecuzione sandboxata protegge.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type config struct {
	// Manager forza il gestore di pacchetti: "auto" (default), "dpkg" o "apk".
	Manager string `json:"manager"`
	// Filter, se valorizzato, tiene solo i pacchetti il cui nome lo contiene.
	Filter string `json:"filter"`
}

type packageInventory struct{}

func (packageInventory) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "package-inventory",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Elenca i pacchetti di sistema installati, con nome e versione, sulla macchina o nel rootfs in cui gira il plugin. Solo lettura; richiede dpkg-query (Debian, Ubuntu) o apk (Alpine). È la base per osv-lookup, che ne cerca le vulnerabilità; non emette finding.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "manager":{"type":"string","title":"Gestore pacchetti","enum":["auto","dpkg","apk"],"default":"auto"},
    "filter":{"type":"string","title":"Filtro sul nome","description":"Tiene solo i pacchetti che contengono questo testo"}
  }
}`),
		Outputs: []plugincontract.Port{
			{Name: "packages", Type: "inventory", Description: "Pacchetti installati con versione"},
			{Name: "count", Type: "number", Description: "Numero di pacchetti trovati"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"name", "version"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Inventario completo per la ricerca di vulnerabilità",
				Description: "Riconosce da solo il gestore di pacchetti ed elenca tutto ciò che è installato. Collegata a osv-lookup, l'uscita packages diventa l'elenco delle vulnerabilità note dei pacchetti; nella tabella vedi nome e versione di ogni pacchetto.",
				Config:      json.RawMessage(`{"manager":"auto"}`),
				Chain:       []string{"package-inventory", "osv-lookup", "kev-check", "markdown-report"},
			},
			{
				Title:       "Solo i pacchetti di OpenSSL",
				Description: "Il filtro tiene i pacchetti il cui nome contiene il testo, senza distinguere maiuscole: con ssl restano openssl e le librerie libssl. Utile per verificare in fretta una versione dopo un advisory.",
				Config:      json.RawMessage(`{"filter":"ssl"}`),
				Chain:       []string{"package-inventory", "osv-lookup", "notify"},
			},
			{
				Title:       "Immagine Alpine con apk",
				Description: "Forza apk invece del rilevamento automatico, che con entrambi i gestori presenti sceglierebbe dpkg. Le versioni escono nella forma di apk (1.2.3-r0) e osv-lookup le confronta con l'ecosistema Alpine.",
				Config:      json.RawMessage(`{"manager":"apk"}`),
				Chain:       []string{"package-inventory", "osv-lookup", "finding-filter", "markdown-report"},
			},
		},
		// none: esegue solo dpkg-query o apk info nel proprio rootfs, in sola
		// lettura e senza rete.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
	}
}

// detect sceglie il gestore di pacchetti disponibile sul sistema.
func detect() (string, error) {
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		return "dpkg", nil
	}
	if _, err := exec.LookPath("apk"); err == nil {
		return "apk", nil
	}
	return "", fmt.Errorf("nessun gestore di pacchetti riconosciuto (attesi dpkg-query o apk)")
}

// list interroga il gestore indicato. Si usano comandi di sola interrogazione:
// dpkg-query con un formato esplicito, che dà nome e versione separati da tab,
// e `apk info -v`, che elenca i soli pacchetti installati.
func list(ctx context.Context, manager string) ([]Package, error) {
	switch manager {
	case "dpkg":
		out, err := run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n")
		if err != nil {
			return nil, err
		}
		return parseDpkg(out), nil
	case "apk":
		out, err := run(ctx, "apk", "info", "-v")
		if err != nil {
			return nil, err
		}
		return parseApk(out), nil
	default:
		return nil, fmt.Errorf("gestore di pacchetti non supportato: %q", manager)
	}
}

func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s ha fallito: %w", name, err)
	}
	return string(out), nil
}

func (p packageInventory) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	manager := cfg.Manager
	if manager == "" || manager == "auto" {
		detected, err := detect()
		if err != nil {
			return plugincontract.Output{}, err
		}
		manager = detected
	}

	pkgs, err := list(ctx, manager)
	if err != nil {
		return plugincontract.Output{}, err
	}

	if cfg.Filter != "" {
		needle := strings.ToLower(cfg.Filter)
		filtered := pkgs[:0:0]
		for _, pkg := range pkgs {
			if strings.Contains(strings.ToLower(pkg.Name), needle) {
				filtered = append(filtered, pkg)
			}
		}
		pkgs = filtered
	}

	rows := make([]map[string]any, 0, len(pkgs))
	for _, pkg := range pkgs {
		rows = append(rows, map[string]any{"name": pkg.Name, "version": pkg.Version})
	}
	render, _ := json.Marshal(map[string]any{"rows": rows})

	return plugincontract.Output{
		Data: map[string]any{
			"packages": map[string]any{"manager": manager, "packages": rows},
			"count":    len(pkgs),
		},
		Render: render,
	}, nil
}

func main() { serve.Serve(packageInventory{}) }
