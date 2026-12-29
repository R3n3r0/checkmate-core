package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// --- dry run ---

// pacchettoVuln raccoglie i finding package-vuln dello stesso pacchetto.
type pacchettoVuln struct {
	eco, nome, versione string
	correzioni          map[string][]string
	impronte            []string
}

// iacVoce raccoglie i finding iac-misconfig dello stesso file e modello.
type iacVoce struct {
	file     string
	modello  *Modello
	righe    [][2]int
	check    []string
	impronte []string
}

// stringaEv legge un campo testuale dell'evidence.
func stringaEv(ev map[string]any, k string) string {
	s, _ := ev[k].(string)
	return strings.TrimSpace(s)
}

func intEv(ev map[string]any, k string) int {
	switch n := ev[k].(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

func listaEv(ev map[string]any, k string) []string {
	var out []string
	switch t := ev[k].(type) {
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case []string:
		out = append(out, t...)
	}
	return out
}

// assetDelRepo dice se l'asset di un finding e' il repository della config
// (la URL del repository, con o senza .git): senza asset in config solo
// questi finding diventano PR, perche' un percorso di un altro repository
// applicato qui cambierebbe un file a caso.
func assetDelRepo(imp impostazioni, asset string) bool {
	a := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(asset), "/"), ".git"))
	return strings.Contains(a, "://") && strings.HasSuffix(a, "/"+strings.ToLower(imp.Repo))
}

// lettoreFile legge i file del repository una volta sola.
type lettoreFile struct {
	f     forgia
	ramo  string
	cache map[string]*FileRemoto
	assen map[string]bool
}

func (l *lettoreFile) leggi(ctx context.Context, p string) (*FileRemoto, error) {
	if fr, ok := l.cache[p]; ok {
		return fr, nil
	}
	if l.assen[p] {
		return nil, errNonTrovato
	}
	fr, err := l.f.LeggiFile(ctx, l.ramo, p)
	if errors.Is(err, errNonTrovato) {
		l.assen[p] = true
		return nil, errNonTrovato
	}
	if err != nil {
		return nil, err
	}
	l.cache[p] = &fr
	return &fr, nil
}
