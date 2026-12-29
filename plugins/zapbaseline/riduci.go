package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"go-va-continous-scanner/plugins/findingkit"
)

// RiduciSpec legge una specifica OpenAPI 3 o Swagger 2 (JSON o YAML) e la
// riscrive in JSON con le sole operazioni GET e HEAD. Ritorna le operazioni
// tenute e quelle scartate.
func RiduciSpec(corpo []byte) ([]byte, int, int, error) {
	var grezza any
	if err := yaml.Unmarshal(corpo, &grezza); err != nil {
		return nil, 0, 0, fmt.Errorf("non e' JSON ne' YAML: %v", findingkit.Tronca(err.Error(), 120))
	}
	doc, ok := normalizza(grezza, 0).(map[string]any)
	if !ok {
		return nil, 0, 0, errors.New("non e' un documento OpenAPI")
	}
	_, o3 := doc["openapi"]
	_, s2 := doc["swagger"]
	if !o3 && !s2 {
		return nil, 0, 0, errors.New("manca il campo openapi o swagger: non e' una specifica OpenAPI")
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return nil, 0, 0, errors.New("specifica senza paths")
	}
	tenute, scartate := 0, 0
	nomi := make([]string, 0, len(paths))
	for p := range paths {
		nomi = append(nomi, p)
	}
	sort.Strings(nomi)
	nuovi := map[string]any{}
	for _, p := range nomi {
		item, ok := paths[p].(map[string]any)
		if !ok || !strings.HasPrefix(p, "/") {
			continue
		}
		pulito := map[string]any{}
		for k, v := range item {
			kl := strings.ToLower(k)
			switch {
			case metodiSicuri[kl]:
				if tenute >= maxOperazioni {
					scartate++
					continue
				}
				pulito[kl] = v
				tenute++
			case chiaviPathItem[k], strings.HasPrefix(k, "x-"):
				pulito[k] = v
			default:
				// post, put, patch, delete, trace, options e $ref (che ZAP
				// risolverebbe scaricando un altro documento).
				if kl != "$ref" {
					scartate++
				}
			}
		}
		if len(pulito) > 0 {
			nuovi[p] = pulito
		}
	}
	doc["paths"] = nuovi
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("riscrittura: %v", err)
	}
	return out, tenute, scartate, nil
}

// normalizza converte le mappe con chiavi non stringa (yaml: 200: ...) in
// map[string]any, cosi' che il documento si riscriva in JSON. La profondita'
// e' limitata: una specifica non ha centinaia di livelli.
func normalizza(v any, prof int) any {
	if prof > 64 {
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = normalizza(e, prof+1)
		}
		return x
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = normalizza(e, prof+1)
		}
		return m
	case []any:
		for i, e := range x {
			x[i] = normalizza(e, prof+1)
		}
		return x
	}
	return v
}
