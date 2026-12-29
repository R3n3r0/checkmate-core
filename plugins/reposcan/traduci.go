package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"os"
	"path/filepath"
	"strings"
)

// TraduciSAST converte il report in finding sast. La chiave non contiene la
// riga, che cambia a ogni modifica sopra il codice: contiene l'impronta delle
// righe trovate, con gli spazi normalizzati.
func TraduciSAST(rep ReportSAST, m *Materializzato, cat *catalogoRegole, asset, bersaglio string) Esito {
	var es Esito
	visti := map[string]bool{}
	for _, r := range rep.Results {
		rel := strings.TrimPrefix(strings.TrimPrefix(relativo(m.Dir, r.Path), bersaglio+"/"), dirHead+"/")
		rel = strings.TrimPrefix(rel, "files/"+dirHead+"/")
		o, ok := m.Origini[dirHead+"/"+rel]
		id, fonte := cat.risolvi(strings.TrimSpace(r.CheckID))
		id = caratteriRegSA.ReplaceAllString(id, "_")
		if len(id) > maxIDRegola {
			id = id[len(id)-maxIDRegola:]
		}
		if !ok || id == "" || r.Start.Line <= 0 {
			es.Scartati++
			continue
		}
		fine := max(r.End.Line, r.Start.Line)
		impronta := improntaRighe(filepath.Join(m.Dir, filepath.FromSlash(dirHead+"/"+rel)), r.Start.Line, fine)
		key := id + "/" + parteChiave(o.Percorso) + "/" + impronta
		if visti[key] {
			continue
		}
		visti[key] = true
		sev, ok := gravitaSAST[strings.ToUpper(strings.TrimSpace(r.Extra.Severity))]
		if !ok {
			sev = plugincontract.SeverityMedium
		}
		ev := map[string]any{
			"rule": id, "file": o.Percorso, "start_line": r.Start.Line, "end_line": fine,
			"scanner": "opengrep", "rule_source": fonte, "snippet_hash": impronta, "commit": o.Commit,
		}
		if v := listaTesti(r.Extra.Metadata["cwe"], maxCWE); len(v) > 0 {
			ev["cwe"] = v
		}
		if v := listaTesti(r.Extra.Metadata["owasp"], maxCWE); len(v) > 0 {
			ev["owasp"] = v
		}
		if c, ok := r.Extra.Metadata["confidence"].(string); ok && c != "" {
			ev["confidence"] = findingkit.Tronca(strings.ToLower(c), 20)
		}
		msg := strings.TrimSpace(r.Extra.Message)
		prima, _, _ := strings.Cut(msg, "\n")
		titolo := fmt.Sprintf("%s: %s (%s)", id, findingkit.Tronca(prima, 120), findingkit.Tronca(o.Percorso, 120))
		f := plugincontract.Finding{
			Asset: asset, Kind: kindSAST, Key: key, Severity: sev,
			Title: titolo, Detail: findingkit.Tronca(msg, maxDettaglio), Evidence: ev,
			References: riferimenti(r.Extra.Metadata["references"]),
		}
		riga := map[string]any{
			"kind": kindSAST, "rule": id, "file": o.Percorso, "line": r.Start.Line,
			"severity": string(sev), "in_head": true, "title": findingkit.Tronca(prima, 160),
		}
		es.aggiungi(f, riga, map[string]bool{})
	}
	return es
}

// improntaRighe e' sha256[:12] delle righe da inizio a fine (al massimo
// maxRighe), con gli spazi ridotti a uno: la stessa riga spostata o
// reindentata resta lo stesso finding.
func improntaRighe(file string, inizio, fine int) string {
	if fine-inizio >= maxRighe {
		fine = inizio + maxRighe - 1
	}
	var testo strings.Builder
	if f, err := os.Open(file); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 1<<20)
		for n := 1; sc.Scan() && n <= fine; n++ {
			if n >= inizio {
				testo.WriteString(strings.Join(strings.Fields(sc.Text()), " "))
				testo.WriteByte('\n')
			}
		}
		f.Close()
	}
	if testo.Len() == 0 {
		fmt.Fprintf(&testo, "riga:%d", inizio)
	}
	h := sha256.Sum256(bytes.TrimSpace([]byte(testo.String())))
	return hex.EncodeToString(h[:])[:12]
}

// listaTesti legge una stringa o una lista di stringhe dei metadata.
func listaTesti(v any, n int) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" && len(out) < n {
			out = append(out, findingkit.Tronca(s, 120))
		}
	}
	switch t := v.(type) {
	case string:
		add(t)
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				add(s)
			}
		}
	}
	return out
}

func riferimenti(v any) []string {
	var grezzi []string
	switch t := v.(type) {
	case string:
		grezzi = []string{t}
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				grezzi = append(grezzi, s)
			}
		}
	}
	var out []string
	for _, u := range grezzi {
		u = strings.TrimSpace(u)
		if len(out) >= maxRiferimenti {
			break
		}
		if (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && len(u) <= maxRiferimento && !strings.ContainsAny(u, " \"<>") {
			out = append(out, u)
		}
	}
	return out
}
