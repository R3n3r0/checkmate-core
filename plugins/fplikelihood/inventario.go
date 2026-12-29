package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugins/findingkit"
	"strconv"
	"strings"
)

// --- inventario -----------------------------------------------------------

// hostInv e' l'inventario di un host.
type hostInv struct {
	Distro        Distro
	OrigineDistro string
	// Sorgenti: pacchetto sorgente → versione del sorgente.
	Sorgenti map[string]string
	// Binari: pacchetto binario → sorgente.
	Binari map[string]string
}

// Inventario e' host → inventario.
type Inventario map[string]*hostInv

const maxRigheInventario = 200000

// LeggiInventario legge la porta packages: l'oggetto di package-inventory o
// di ssh-host-inventory ({asset, ecosystem, manager, packages: [...]}), una
// lista di questi oggetti (collect dopo un ciclo), o una lista di righe con
// asset o host. Le righe senza un host si scartano: la versione installata
// non si attribuisce a caso.
func LeggiInventario(v any) (Inventario, int) {
	inv := Inventario{}
	if v == nil {
		return inv, 0
	}
	b, err := json.Marshal(v)
	if err != nil {
		return inv, 1
	}
	var generico any
	if json.Unmarshal(b, &generico) != nil {
		return inv, 1
	}
	scartate, righe := 0, 0
	var visita func(x any, host, eco string, prof int)
	visita = func(x any, host, eco string, prof int) {
		if prof > 4 {
			return
		}
		switch t := x.(type) {
		case []any:
			for _, e := range t {
				visita(e, host, eco, prof+1)
			}
		case map[string]any:
			if l, ok := t["packages"].([]any); ok {
				h := host
				if a := testoCampo(t, "asset", "host"); a != "" {
					h = a
				}
				e := eco
				if s := testoCampo(t, "ecosystem"); s != "" {
					e = s
				}
				visita(l, h, e, prof+1)
				return
			}
			righe++
			if righe > maxRigheInventario {
				scartate++
				return
			}
			nome, ver := testoCampo(t, "name"), testoCampo(t, "version")
			h := host
			if a := testoCampo(t, "asset", "host"); a != "" {
				h = a
			}
			e := eco
			if s := testoCampo(t, "ecosystem"); s != "" {
				e = s
			}
			h = findingkit.Host(h)
			if h == "" || nome == "" || ver == "" || len(nome) > 256 || len(ver) > 128 {
				scartate++
				return
			}
			hi := inv[h]
			if hi == nil {
				hi = &hostInv{Sorgenti: map[string]string{}, Binari: map[string]string{}}
				inv[h] = hi
			}
			if hi.Distro.Vuota() {
				if d := DistroDaEcosistema(e); !d.Vuota() {
					hi.Distro, hi.OrigineDistro = d, origineInventario
				} else if d := DistroDaVersioneRPM(ver); !d.Vuota() {
					hi.Distro, hi.OrigineDistro = d, origineVersioneRPM
				}
			}
			if _, c := hi.Sorgenti[nome]; !c {
				hi.Sorgenti[nome] = ver
			}
			if bin := testoCampo(t, "binary"); bin != "" && bin != nome {
				hi.Binari[bin] = nome
			}
		}
	}
	visita(generico, "", "", 0)
	return inv, scartate
}

func testoCampo(m map[string]any, chiavi ...string) string {
	for _, k := range chiavi {
		switch v := m[k].(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}
