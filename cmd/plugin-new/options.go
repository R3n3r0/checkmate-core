package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// nameRe è la forma ammessa per il nome del plugin: kebab-case, cioè
// minuscole e cifre separate da un solo trattino, a partire da una lettera.
var nameRe = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// maxNameLen limita il nome: finisce nell'ID del plugin ("nome@runtime") e
// nei nomi dei rootfs, che l'host accetta fino a 200 caratteri.
const maxNameLen = 64

// categories sono le categorie di plugincontract.Category.
var categories = []string{"scan", "healthcheck", "exploit", "webappscan", "inventory", "diff", "alert", "llm", "transform"}

// options sono i parametri della generazione.
type options struct {
	Name     string
	Category string
	Dir      string
	Findings bool
	// Module è il percorso del modulo che contiene plugincontract.
	Module string
}

// tmplData sono i valori usati dai template.
type tmplData struct {
	Name          string
	Category      string
	CategoryConst string
	Findings      bool
	Module        string
	Dir           string
	BinName       string
}

// validate controlla i parametri e applica i default.
func (o *options) validate() error {
	if o.Name == "" {
		return errors.New("manca -name")
	}
	if len(o.Name) > maxNameLen || !nameRe.MatchString(o.Name) {
		return fmt.Errorf("nome %q non valido: usa il kebab-case (minuscole, cifre e trattini singoli, a partire da una lettera; al massimo %d caratteri)", o.Name, maxNameLen)
	}
	if o.Category == "" {
		return errors.New("manca -category")
	}
	valid := false
	for _, c := range categories {
		if o.Category == c {
			valid = true
			break
		}
	}
	if !valid {
		return fmt.Errorf("categoria %q non valida: usa una fra %s", o.Category, strings.Join(categories, ", "))
	}
	if o.Dir == "" {
		o.Dir = filepath.Join("plugins", strings.ReplaceAll(o.Name, "-", "_"))
	}
	if o.Module == "" {
		return errors.New("-module non può essere vuoto")
	}
	return nil
}

// categoryConst ritorna il nome della costante plugincontract per la categoria.
func categoryConst(c string) string {
	switch c {
	case "scan":
		return "CategoryScan"
	case "healthcheck":
		return "CategoryHealthcheck"
	case "exploit":
		return "CategoryExploit"
	case "webappscan":
		return "CategoryWebAppScan"
	case "inventory":
		return "CategoryInventory"
	case "diff":
		return "CategoryDiff"
	case "alert":
		return "CategoryAlert"
	case "llm":
		return "CategoryLLM"
	default:
		return "CategoryTransform"
	}
}
