package nodo

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"go-va-continous-scanner/services/policy"
)

// Bersagli raccoglie i bersagli di una chiamata: i valori dei campi della
// config che indicano un bersaglio (policy.CampoBersaglio, o dichiarati con
// x-target nel ConfigSchema, tranne i destinatari "email") e gli altri
// valori dati da chi chiama (ValoriDegliIngressi, le destinazioni
// dell'agente con Host). Una stringa della config può elencarne più d'uno,
// separati da virgole, punti e virgola o spazi. Ogni valore passa da
// policy.BersaglioDi con il tipo del campo: x-target, o policy.TipoDelCampo.
// Un valore ambiguo non si scarta: finisce in Raccolta.Ambigui (tranne i
// Valore.Facoltativo, che si ignorano), e così un oggetto dentro un campo
// bersaglio della config. Si tengono al massimo MaxBersagli host distinti.
//
// altriIncompleti dice che chi ha raccolto gli altri valori si è fermato ai
// suoi limiti; con la visita della config fermata da MaxVisite,
// MaxProfondita o dal suo tetto di voci è Raccolta.ForseAltri.
func Bersagli(config, schema json.RawMessage, altri []Valore, altriIncompleti bool) Raccolta {
	var rc Raccolta
	visto := map[string]bool{}
	ambiguo := map[string]bool{}
	var raccolti []string
	aggiungi := func(v Valore) {
		var h string
		ok := v.Forma == ""
		if ok {
			h, _, ok = policy.BersaglioDi(v.Testo, v.Tipo)
		}
		if !ok {
			if v.Facoltativo {
				return
			}
			d := descrivi(v)
			if ambiguo[d] {
				return
			}
			ambiguo[d] = true
			if len(rc.Ambigui) >= policy.MaxAmbigui {
				rc.ForseAltri = true
				return
			}
			rc.Ambigui = append(rc.Ambigui, d)
			return
		}
		if h == "" || visto[h] {
			return
		}
		visto[h] = true
		if len(raccolti) >= MaxBersagli {
			rc.Fuori++
			return
		}
		raccolti = append(raccolti, h)
	}
	valori, troncata := valoriBersaglio(config, schema)
	for _, v := range valori {
		aggiungi(v)
	}
	for _, v := range altri {
		aggiungi(v)
	}
	rc.Bersagli = policy.NormalizzaBersagli(raccolti)
	rc.Fuori += len(raccolti) - len(rc.Bersagli)
	rc.ForseAltri = rc.ForseAltri || troncata || altriIncompleti
	return rc
}

// separaVoci divide una stringa di un campo bersaglio nelle sue voci.
func separaVoci(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
}

// valoriBersaglio sono i valori dei campi bersaglio della config, le
// stringhe già divise in voci, in ordine di chiave; un oggetto dentro un
// campo bersaglio è un valore con Forma. La visita ha i limiti MaxVisite e
// MaxProfondita, e tiene al massimo 4*MaxBersagli voci; troncata dice che
// uno dei limiti l'ha fermata prima di vedere tutto, o che la config non
// si legge: una config illeggibile non è una config senza bersagli (il
// plugin potrebbe leggerla a modo suo, con un json.Decoder che si ferma al
// primo valore), e la raccolta è incompleta.
func valoriBersaglio(config, schema json.RawMessage) (out []Valore, troncata bool) {
	if len(bytes.TrimSpace(config)) == 0 {
		return nil, false
	}
	var radice any
	if json.Unmarshal(config, &radice) != nil {
		return nil, true
	}
	dichiarati := policy.CampiDichiarati(schema)
	// tipo dice se il campo k è un bersaglio, e di che tipo.
	tipo := func(k string) (string, bool) {
		if t, ok := dichiarati[k]; ok {
			return t, !strings.EqualFold(t, policy.TipoEmail)
		}
		return policy.TipoDelCampo(k), policy.CampoBersaglio(k)
	}
	visite := 0
	// fermata segna un valore che i limiti lasciano fuori; un numero o un
	// booleano non ha bersagli e non conta.
	fermata := func(v any) {
		switch v.(type) {
		case nil, bool, float64:
		default:
			troncata = true
		}
	}
	// raccogli prende le stringhe di un campo bersaglio, anche dentro liste.
	// Un numero o un booleano nella config non è un host (max_origins: 5);
	// un oggetto sì, forse, e non si sa leggere.
	var raccogli func(k, t string, v any, livello int)
	raccogli = func(k, t string, v any, livello int) {
		visite++
		if visite > MaxVisite || livello > MaxProfondita || len(out) >= MaxBersagli*4 {
			fermata(v)
			return
		}
		switch x := v.(type) {
		case string:
			for _, s := range separaVoci(x) {
				out = append(out, Valore{Campo: k, Testo: s, Tipo: t})
			}
		case []any:
			for _, e := range x {
				raccogli(k, t, e, livello+1)
			}
		case map[string]any:
			out = append(out, Valore{Campo: k, Tipo: t, Forma: "un oggetto"})
		}
	}
	var visita func(v any, livello int)
	visita = func(v any, livello int) {
		visite++
		if visite > MaxVisite || livello > MaxProfondita {
			fermata(v)
			return
		}
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				visita(e, livello+1)
			}
		case map[string]any:
			for _, k := range chiaviOrdinate(x) {
				if t, ok := tipo(k); ok {
					raccogli(k, t, x[k], livello+1)
				} else {
					visita(x[k], livello+1)
				}
			}
		}
	}
	visita(radice, 0)
	return out, troncata
}

// chiaviOrdinate sono le chiavi di m in ordine alfabetico: il risultato non
// dipende dall'ordine delle mappe.
func chiaviOrdinate(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
