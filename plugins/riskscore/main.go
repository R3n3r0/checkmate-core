// risk-score dà un punteggio di rischio a ogni finding e a ogni asset, a
// partire dai finding prodotti a monte. Non scansiona nulla.
//
// La formula, per un finding:
//
//		punteggio = peso(gravità) × sfruttabilità × esposizione × criticità(asset)
//
//	  - peso: info 0, low 1, medium 4, high 7, critical 10 (sostituibili);
//	  - sfruttabilità: ×kev_factor (2) se evidence.kev è vero, altrimenti
//	    ×exploit_factor (1,5) se evidence.exploit_public è vero (exploit-intel:
//	    un exploit pubblico conta meno di uno sfruttamento osservato, e con il
//	    KEV non si somma); per (1 + EPSS) se c'è evidence.epss (probabilità
//	    0–1; un valore fra 1 e 100 vale come percentuale);
//	  - esposizione: ×exposure_internet (2) se l'asset ha un finding
//	    internet-exposure (sulla stessa porta, o senza porta), altrimenti
//	    ×exposure_open_port (1,5) se c'è un open-port sulla stessa porta dello
//	    stesso host, altrimenti ×1;
//	  - criticità: dalla config asset_criticality (asset o glob → peso), vince il
//	    pattern più specifico; senza un pattern, dalla criticità che
//	    l'operatore ha dato all'host nella pagina Asset (Input.AssetMeta,
//	    pesata con asset_meta_weights); altrimenti default 1.
//
// Per un asset (l'host): il punteggio più alto fra i suoi finding più un
// decimo della somma degli altri. Tutto è arrotondato a due decimali e
// ordinato in modo stabile: a parità di ingresso l'uscita è la stessa.
//
// Proprietà dei finding: il nodo emette solo finding NUOVI di kind "risk"
// (key "asset-score", uno per asset). I finding a monte non vengono
// riemessi: restano di chi li ha prodotti, e la loro risoluzione non dipende
// da questo nodo. L'elenco ordinato va sulla porta "prioritized".
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

func (riskScore) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	p, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	p.meta = in.AssetMeta
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che li produce")
	}
	// I risk di un altro risk-score non si valutano di nuovo, e i
	// root-cause di llm-root-cause riassumono finding gia' presenti; cosi'
	// i risk-quant di fair-quant, che sono lo stesso rischio in valuta.
	fs := findingkit.SenzaKind(r.Finding, findingkit.KindRisk, findingkit.KindRootCause, "risk-quant")
	voci := Valuta(p, fs)
	assets := PerAsset(p, voci)

	prioritized := make([]any, 0, min(len(voci), p.top))
	righe := make([]map[string]any, 0, min(len(voci), 100))
	for i, v := range voci {
		if i >= p.top {
			break
		}
		m := findingkit.Mappa(v.Finding)
		m["rank"] = i + 1
		m["score"] = v.Punteggio
		m["factors"] = v.Fattori
		m["explanation"] = v.Spiegazione
		prioritized = append(prioritized, m)
		if i < 100 {
			righe = append(righe, map[string]any{
				"score": v.Punteggio, "severity": string(v.Finding.Severity), "asset": v.Finding.Asset,
				"kind": v.Finding.Kind, "key": v.Finding.Key, "explanation": v.Spiegazione,
			})
		}
	}
	tabella := make([]any, 0, len(assets))
	fsRisk := make([]plugincontract.Finding, 0, len(assets))
	for _, a := range assets {
		tabella = append(tabella, map[string]any{
			"asset": a.Host, "score": a.Punteggio, "severity": string(a.Gravita), "findings": len(a.Voci),
			"criticality": a.Criticita, "top_kind": a.Voci[0].Finding.Kind, "top_key": a.Voci[0].Finding.Key,
			"top_score": a.Voci[0].Punteggio, "owner": p.meta[plugincontract.HostOf(a.Host)].Owner,
		})
		f := findingAsset(p, a)
		if f.Normalize() {
			fsRisk = append(fsRisk, f)
		}
	}

	data := map[string]any{"prioritized": prioritized, "assets": tabella}
	stato := map[string]any{"inputs": r.Porte, "findings_in": len(fs), "discarded": r.Scartati, "over_limit": r.Oltre}
	// Solo con tutti gli ingressi attesi (e senza tagli) il nodo "ha guardato":
	// altrimenti non emette findings e i risk del run prima restano aperti.
	if findingkit.Completo(r, p.attesi) && r.Oltre == 0 {
		data[plugincontract.FindingsPort] = plugincontract.FindingsData(fsRisk)
	} else {
		stato["warning"] = fmt.Sprintf("arrivati %d ingressi su %d attesi (o finding oltre il limite): finding risk non emessi", len(r.Porte), max(p.attesi, 1))
	}
	data["status"] = stato
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: data, Render: render}, nil
}

// num formatta un numero senza zeri inutili.
func num(x float64) string {
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", x), "0"), ".")
}

var Plugin plugincontract.Plugin = riskScore{}

func main() { serve.Serve(Plugin) }
