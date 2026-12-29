package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// fileRegole e' la forma di un file di regole, per conoscerne gli id.
type fileRegole struct {
	Rules []struct {
		ID string `yaml:"id"`
	} `yaml:"rules"`
}

// idRegole legge gli id delle regole di un file YAML.
func idRegole(b []byte) ([]string, error) {
	var f fileRegole
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range f.Rules {
		if id := strings.TrimSpace(r.ID); id != "" {
			out = append(out, id)
		}
	}
	return out, nil
}

// catalogoRegole raccoglie gli id delle regole e la loro fonte. opengrep
// antepone all'id il percorso del file di regole (con i punti): per una
// chiave stabile si torna all'id scritto nella regola.
type catalogoRegole struct {
	id    []string // dal piu' lungo
	fonte map[string]string
}

func (c *catalogoRegole) aggiungi(ids []string, fonte string) {
	for _, id := range ids {
		if _, ok := c.fonte[id]; !ok {
			c.fonte[id] = fonte
			c.id = append(c.id, id)
		}
	}
}

// risolvi ritorna l'id della regola e la sua fonte (builtin, operator).
func (c *catalogoRegole) risolvi(checkID string) (string, string) {
	for _, id := range c.id {
		if checkID == id || strings.HasSuffix(checkID, "."+id) {
			return id, c.fonte[id]
		}
	}
	return checkID, "unknown"
}

// preparaRegole scrive le regole incluse nella cartella del run e legge gli
// id di quelle dell'operatore.
func preparaRegole(lavoro string, imp impostazioni) ([]string, *catalogoRegole, error) {
	cat := &catalogoRegole{fonte: map[string]string{}}
	var config []string
	if imp.regoleIncluse {
		p := filepath.Join(lavoro, fileRegoleIncl)
		if err := os.WriteFile(p, regoleIncluse, 0o600); err != nil {
			return nil, nil, err
		}
		ids, err := idRegole(regoleIncluse)
		if err != nil {
			return nil, nil, fmt.Errorf("regole incluse non valide: %w", err)
		}
		cat.aggiungi(ids, "builtin")
		config = append(config, fileRegoleIncl)
	}
	if imp.DirRegole != "" {
		err := filepath.WalkDir(imp.DirRegole, func(p string, de os.DirEntry, err error) error {
			if err != nil || de.IsDir() {
				return err
			}
			if e := strings.ToLower(filepath.Ext(p)); e != ".yaml" && e != ".yml" {
				return nil
			}
			info, err := de.Info()
			if err != nil || info.Size() > maxByteRegole || !info.Mode().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			if ids, err := idRegole(b); err == nil {
				cat.aggiungi(ids, "operator")
			}
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("sast_rules_dir non leggibile: %v", err)
		}
		config = append(config, imp.DirRegole)
	}
	sort.SliceStable(cat.id, func(i, j int) bool { return len(cat.id[i]) > len(cat.id[j]) })
	return config, cat, nil
}
