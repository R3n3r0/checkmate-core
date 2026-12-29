package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"go-va-continous-scanner/plugins/lockfilekit"
)

// sorgente e' un file da leggere.
type sorgente struct {
	url       *url.URL
	percorso  string // relativo a mount_dir
	nome      string // nome del file, per il formato
	testo     []byte // contenuto gia' presente
	origine   string
	etichetta string // come compare in "file": URL senza query, percorso, nome
}

// raccogliSorgenti mette insieme i file della config e quelli del nodo a
// monte, senza doppioni.
func raccogliSorgenti(imp impostazioni, dati map[string]any) ([]sorgente, error) {
	var out []sorgente
	visti := map[string]bool{}
	aggiungi := func(s sorgente) error {
		k := s.etichetta
		if s.testo != nil {
			k = "testo\x00" + s.nome + "\x00" + string(s.testo)
		}
		if visti[k] {
			return nil
		}
		visti[k] = true
		if len(out) >= imp.maxFile {
			return fmt.Errorf("piu' di %d file da leggere: alza max_files (al massimo %d)", imp.maxFile, maxFileMassimo)
		}
		out = append(out, s)
		return nil
	}
	daURL := func(s string) error {
		u, err := validaURL(s, imp.PermettiHTTP)
		if err != nil {
			return err
		}
		return aggiungi(sorgente{url: u, nome: path.Base(u.Path), etichetta: etichettaURL(u), origine: origineURL(u)})
	}
	for _, u := range imp.URLs {
		if err := daURL(u); err != nil {
			return nil, err
		}
	}
	for _, p := range imp.Paths {
		if err := aggiungi(sorgente{percorso: filepath.Clean(strings.TrimSpace(p)), nome: path.Base(filepath.ToSlash(p)), etichetta: filepath.ToSlash(filepath.Clean(p)), origine: origMount}); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(imp.Testo) != "" {
		nome := imp.Filename
		if nome == "" {
			nome = "text"
		}
		if err := aggiungi(sorgente{testo: []byte(imp.Testo), nome: nome, etichetta: nome, origine: origRepo}); err != nil {
			return nil, err
		}
	}
	v, ok := dati["files"]
	if !ok || v == nil {
		return out, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ingresso files non serializzabile")
	}
	if len(b) > maxTotale {
		return nil, fmt.Errorf("ingresso files oltre %d MiB", maxTotale>>20)
	}
	var generico any
	if err := json.Unmarshal(b, &generico); err != nil {
		return nil, fmt.Errorf("ingresso files non leggibile")
	}
	var visita func(x any, prof int) error
	visita = func(x any, prof int) error {
		if prof > 3 {
			return fmt.Errorf("ingresso files annidato troppo in profondita'")
		}
		switch t := x.(type) {
		case string:
			s := strings.TrimSpace(t)
			if s == "" {
				return nil
			}
			if !strings.ContainsAny(s, "\n") && strings.Contains(s, "://") {
				return daURL(s)
			}
			if !strings.ContainsAny(s, "\n") && imp.MountDir != "" && validaRelativo(s) == nil && lockfilekit.FormatoDaNome(s) != "" {
				return aggiungi(sorgente{percorso: filepath.Clean(s), nome: path.Base(filepath.ToSlash(s)), etichetta: filepath.ToSlash(filepath.Clean(s)), origine: origMount})
			}
			return aggiungi(sorgente{testo: []byte(t), nome: "files", etichetta: "files", origine: origRepo})
		case []any:
			for _, el := range t {
				if err := visita(el, prof+1); err != nil {
					return err
				}
			}
		case map[string]any:
			return daOggetto(imp, t, aggiungi, daURL)
		}
		return nil
	}
	if err := visita(generico, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// daOggetto interpreta un oggetto dell'ingresso files.
func daOggetto(imp impostazioni, t map[string]any, aggiungi func(sorgente) error, daURL func(string) error) error {
	stringa := func(k string) string { s, _ := t[k].(string); return strings.TrimSpace(s) }
	if u := stringa("url"); u != "" {
		return daURL(u)
	}
	// Un finding http-exposure: asset e' l'origine, key il percorso.
	if k, a := stringa("key"), stringa("asset"); strings.HasPrefix(k, "/") && strings.Contains(a, "://") && stringa("kind") != "" {
		if lockfilekit.FormatoDaNome(k) == "" {
			return nil
		}
		return daURL(strings.TrimRight(a, "/") + k)
	}
	if p := stringa("path"); p != "" && imp.MountDir != "" {
		if err := validaRelativo(p); err != nil {
			return err
		}
		return aggiungi(sorgente{percorso: filepath.Clean(p), nome: path.Base(filepath.ToSlash(p)), etichetta: filepath.ToSlash(filepath.Clean(p)), origine: origMount})
	}
	for _, k := range []string{"content", "text", "body"} {
		if c, ok := t[k].(string); ok && strings.TrimSpace(c) != "" {
			nome := primoNonVuoto(stringa("filename"), stringa("name"), "files")
			return aggiungi(sorgente{testo: []byte(c), nome: nome, etichetta: nome, origine: origRepo})
		}
	}
	// Il corpo JSON di un lockfile gia' decodificato (il nodo http).
	if lockfilekit.FormatoDaContenuto(mustJSON(t)) != "" {
		return aggiungi(sorgente{testo: mustJSON(t), nome: "files", etichetta: "files", origine: origRepo})
	}
	return nil
}

// primoNonVuoto ritorna il primo valore non vuoto.
func primoNonVuoto(s ...string) string {
	for _, x := range s {
		if x = strings.TrimSpace(x); x != "" {
			return x
		}
	}
	return ""
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
