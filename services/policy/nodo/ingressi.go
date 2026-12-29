package nodo

import (
	"encoding/json"
	"sort"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// Gli ingressi di un nodo, per il controllo dei bersagli
// (docs/DESIGN-POLICY.md §6, passo 6). Un plugin legge l'host da una porta
// (una stringa, o un oggetto e il campo indicato dal suo *_path), o dai
// campi che legge per default (url di js-secrets). La visita legge come
// campi bersaglio:
//
//   - le chiavi di policy.CampiDato e policy.CampiIngresso;
//   - per il nodo, l'ultimo segmento (non un indice) di ogni valore dei
//     campi *_path della sua config, con la sintassi di xform.Lookup:
//     host_path "risultato.addr" fa leggere addr;
//   - le stringhe direttamente su una porta che indica un bersaglio
//     (policy.CampoBersaglio del nome della porta: host, url, target...), o
//     in liste su quella porta.
//
// Le chiavi si confrontano senza maiuscole, a qualunque profondità: è più
// di quello che il plugin legge, mai meno. In quei campi ogni valore passa
// da policy.BersaglioDi, e uno ambiguo, un numero, un booleano o un
// oggetto rende la richiesta non verificabile. Le stringhe nelle liste
// fuori da quei campi si guardano come prima (HostDegliIngressi): se sono
// un host si controllano, se no si ignorano.

// contesto è dove sta un valore durante la visita degli ingressi.
type contesto struct {
	campo string
	tipo  string
	// modo: fuori da un campo bersaglio, su una porta bersaglio, dentro
	// una chiave bersaglio.
	modo int
}

const (
	fuoriCampo = iota
	suPorta
	inChiave
)

// ValoriDegliIngressi sono i valori dei campi bersaglio negli ingressi data
// di un nodo con la config config, da passare a Bersagli. Porte e chiavi si
// visitano in ordine alfabetico, così il risultato non dipende dall'ordine
// delle mappe; i doppioni si tolgono.
//
// incompleti dice che la visita si è fermata prima di vedere tutto: il
// tetto MaxVisite, un valore (non un numero né un booleano) oltre
// MaxProfondita, più di 4*MaxBersagli valori distinti, un valore Go troppo
// grande da riportare a JSON.
func ValoriDegliIngressi(data map[string]any, config json.RawMessage) (valori []Valore, incompleti bool) {
	campi := chiaviDaiPercorsi(config)
	for _, c := range policy.CampiDato {
		campi[c] = true
	}
	for _, c := range policy.CampiIngresso {
		campi[c] = true
	}
	// campoDi è il campo di campi a cui corrisponde la chiave k, con
	// strings.EqualFold come encoding/json abbina le chiavi ai campi di una
	// struct: "hoſt" (U+017F) arriva al campo host del plugin, e qui è host.
	campoDi := func(k string) (string, bool) {
		if l := strings.ToLower(k); campi[l] {
			return l, true
		}
		for c := range campi {
			if strings.EqualFold(k, c) {
				return c, true
			}
		}
		return "", false
	}
	visto := map[Valore]bool{}
	pieno := false
	aggiungi := func(v Valore) {
		if pieno || visto[v] {
			return
		}
		if len(valori) >= MaxBersagli*4 {
			pieno, incompleti = true, true
			return
		}
		visto[v] = true
		valori = append(valori, v)
	}
	visite := 0
	var visita func(v any, c contesto, livello int)
	visita = func(v any, c contesto, livello int) {
		visite++
		if v == nil || pieno {
			return
		}
		if visite > MaxVisite || livello > MaxProfondita {
			switch v.(type) {
			case bool, float64, int, int64, json.Number:
			default:
				incompleti = true
			}
			return
		}
		switch x := v.(type) {
		case string:
			if c.modo == fuoriCampo {
				aggiungi(Valore{Campo: c.campo, Testo: x, Tipo: c.tipo, Facoltativo: true})
				return
			}
			for _, s := range separaVoci(x) {
				aggiungi(Valore{Campo: c.campo, Testo: s, Tipo: c.tipo})
			}
		case []string:
			for _, e := range x {
				visita(e, c, livello+1)
			}
		case []any:
			for _, e := range x {
				visita(e, c, livello+1)
			}
		case map[string]any:
			if c.modo == inChiave {
				aggiungi(Valore{Campo: c.campo, Tipo: c.tipo, Forma: "un oggetto"})
				return
			}
			chiavi := make([]string, 0, len(x))
			for k := range x {
				chiavi = append(chiavi, k)
			}
			sort.Strings(chiavi)
			for _, k := range chiavi {
				e := x[k]
				if c, ok := campoDi(k); ok {
					visita(e, contesto{campo: k, tipo: policy.TipoDelCampo(c), modo: inChiave}, livello+1)
					continue
				}
				switch e.(type) {
				case []any, []string, map[string]any:
					visita(e, contesto{campo: k, tipo: policy.TipoHost}, livello+1)
				}
			}
		case bool:
			if c.modo != fuoriCampo {
				aggiungi(Valore{Campo: c.campo, Tipo: c.tipo, Forma: "un booleano"})
			}
		case float64, int, int64, json.Number:
			if c.modo != fuoriCampo {
				aggiungi(Valore{Campo: c.campo, Tipo: c.tipo, Forma: "un numero"})
			}
		default:
			// Valori Go di un plugin .so (struct, liste tipizzate): un giro
			// per JSON li riporta alle forme sopra.
			b, err := json.Marshal(v)
			if err != nil || len(b) > 8<<20 {
				incompleti = true
				return
			}
			var g any
			if json.Unmarshal(b, &g) == nil {
				visita(g, c, livello)
			}
		}
	}
	porte := make([]string, 0, len(data))
	for k := range data {
		porte = append(porte, k)
	}
	sort.Strings(porte)
	for _, p := range porte {
		c := contesto{campo: p, tipo: policy.TipoHost}
		if policy.CampoBersaglio(p) {
			c = contesto{campo: p, tipo: policy.TipoDelCampo(p), modo: suPorta}
		}
		visita(data[p], c, 0)
	}
	return valori, incompleti
}
