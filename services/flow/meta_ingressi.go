package flow

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/policy"
	"sort"
)

// metaDegliIngressi ritorna i metadati degli host che compaiono negli
// ingressi del nodo (HostDegliIngressi, al massimo
// plugincontract.MaxAssetMetaHosts host).
//
// Un workflow di un team riceve solo i metadati degli asset che vede: del
// team e comuni.
func (s *Service) metaDegliIngressi(hosts []string, perimetro accesso.Accesso) (map[string]plugincontract.AssetMeta, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	righe, err := s.findings.MetaFor(hosts)
	if err != nil {
		return nil, err
	}
	out := make(map[string]plugincontract.AssetMeta, len(righe))
	for h, m := range righe {
		if !perimetro.Vede(m.Team) {
			continue
		}
		out[h] = plugincontract.AssetMeta{Owner: m.Owner, Tags: findings.SplitTags(m.Tags), Criticality: m.Criticality}
	}
	return out, nil
}

// HostDegliIngressi raccoglie gli host (con plugincontract.HostOf) che
// compaiono negli ingressi, per i metadati degli asset: i campi asset,
// host, ip, target e hostname degli oggetti, e le stringhe dentro le liste o
// direttamente su una porta. Non è un controllo di sicurezza: un valore che
// HostOf non legge si salta, mentre il controllo dei bersagli legge gli
// ingressi con nodo.ValoriDegliIngressi. Al
// massimo max host distinti, nell'ordine in cui si incontrano; porte e
// chiavi si visitano in ordine alfabetico, così il risultato non dipende
// dall'ordine delle mappe.
//
// incompleti dice che la visita si è fermata prima di vedere tutto: un host
// distinto oltre max, il tetto delle visite, un valore oltre la profondità
// massima o troppo grande da riportare a JSON.
func HostDegliIngressi(data map[string]any, max int) (hosts []string, incompleti bool) {
	visto := map[string]bool{}
	var out []string
	visite := 0
	pieno := false
	aggiungi := func(v any) {
		if s, ok := v.(string); ok && !pieno {
			if h := plugincontract.HostOf(s); h != "" && !visto[h] {
				if len(out) >= max {
					pieno, incompleti = true, true
					return
				}
				visto[h] = true
				out = append(out, h)
			}
		}
	}
	var visita func(v any, livello int)
	visita = func(v any, livello int) {
		visite++
		if v == nil || pieno {
			return
		}
		if visite > maxVisite || livello > maxProfondita {
			switch v.(type) {
			case bool, float64, int, int64, json.Number:
			default:
				incompleti = true
			}
			return
		}
		switch t := v.(type) {
		case string:
			aggiungi(t)
		case []string:
			for _, e := range t {
				aggiungi(e)
			}
		case []any:
			for _, e := range t {
				visita(e, livello+1)
			}
		case map[string]any:
			// policy.CampiDato: asset dei finding, host e ip delle righe di
			// inventario, target delle scansioni.
			for _, c := range policy.CampiDato {
				aggiungi(t[c])
			}
			chiavi := make([]string, 0, len(t))
			for k, e := range t {
				switch e.(type) {
				case []any, map[string]any:
					chiavi = append(chiavi, k)
				}
			}
			sort.Strings(chiavi)
			for _, k := range chiavi {
				visita(t[k], livello+1)
			}
		case bool, float64, int, int64, json.Number:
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
				switch g.(type) {
				case []any, map[string]any:
					visita(g, livello)
				}
			}
		}
	}
	porte := make([]string, 0, len(data))
	for k := range data {
		porte = append(porte, k)
	}
	sort.Strings(porte)
	for _, p := range porte {
		visita(data[p], 0)
	}
	return out, incompleti
}
