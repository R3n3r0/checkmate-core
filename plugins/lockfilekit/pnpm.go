package lockfilekit

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var suffissoPeer = regexp.MustCompile(`(\(.*\))+$`)

// chiavePnpm scompone una chiave di packages di pnpm-lock.yaml:
// "/lodash/4.17.21" (v5), "/@babel/core@7.0.0(react@18.2.0)" (v6),
// "lodash@4.17.21" (v9).
func chiavePnpm(k string) (string, string) {
	k = strings.TrimPrefix(k, "/")
	k = suffissoPeer.ReplaceAllString(k, "")
	inizio := 0
	if strings.HasPrefix(k, "@") {
		inizio = 1
	}
	if i := strings.LastIndex(k, "@"); i > inizio {
		return k[:i], k[i+1:]
	}
	// v5: il nome finisce all'ultima "/", e "_" separa le dipendenze peer.
	i := strings.LastIndex(k, "/")
	if i <= 0 {
		return "", ""
	}
	v := k[i+1:]
	if j := strings.IndexByte(v, '_'); j > 0 {
		v = v[:j]
	}
	return k[:i], v
}

func leggiPnpm(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Pacchetti map[string]struct {
			Dev     *bool  `yaml:"dev"`
			Version string `yaml:"version"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("pnpm-lock.yaml non interpretabile: %v", err)
	}
	var out []Dipendenza
	for k, v := range lock.Pacchetti {
		nome, ver := chiavePnpm(k)
		if v.Version != "" && versioneNpmUsabile(v.Version) {
			ver = v.Version
		}
		if nome == "" {
			continue
		}
		d := Dipendenza{Nome: nome, Versione: ver, Dev: v.Dev != nil && *v.Dev}
		if !versioneNpmUsabile(ver) {
			d.NonRisolta = "versione non dal registry npm"
		}
		out = append(out, d)
	}
	return out, nil
}
