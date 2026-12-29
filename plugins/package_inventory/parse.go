package main

import "strings"

// Package è un pacchetto di sistema installato.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// parseDpkg interpreta l'output di:
//
//	dpkg-query -W -f=${Package}\t${Version}\n
//
// Una riga per pacchetto, nome e versione separati da tab.
func parseDpkg(out string) []Package {
	var pkgs []Package
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, version, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		name, version = strings.TrimSpace(name), strings.TrimSpace(version)
		if name == "" {
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
	}
	return pkgs
}

// parseApk interpreta l'output di `apk info -v`, dove ogni riga ha la forma
// "<nome>-<versione>-r<release>" con il nome che a sua volta può contenere
// trattini (es. "ca-certificates-bundle-20240705-r0").
//
// La versione è quindi ricostruita dalla coda: si prendono gli ultimi due campi
// separati da trattino quando il penultimo inizia con una cifra, cioè quando è
// davvero un numero di versione e non un pezzo del nome.
func parseApk(out string) []Package {
	var pkgs []Package
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, version := splitApkLine(line)
		if name == "" {
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: version})
	}
	return pkgs
}

func splitApkLine(line string) (name, version string) {
	parts := strings.Split(line, "-")
	if len(parts) < 3 {
		// Nessuna coda "-<versione>-r<release>" riconoscibile.
		return line, ""
	}
	verIdx := len(parts) - 2
	if !startsWithDigit(parts[verIdx]) {
		return line, ""
	}
	return strings.Join(parts[:verIdx], "-"), strings.Join(parts[verIdx:], "-")
}

func startsWithDigit(s string) bool {
	return s != "" && s[0] >= '0' && s[0] <= '9'
}
