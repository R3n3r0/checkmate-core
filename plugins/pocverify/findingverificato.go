package main

// Costruzione del finding poc-verified emesso per ogni verifica.

import (
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// findingVerificato costruisce il finding emesso per una verifica. La gravità
// viene dal finding d'origine e sale di un grado SOLO se la verifica ha
// confermato e la config lo chiede: il modello non la cambia.
func findingVerificato(p parametri, f plugincontract.Finding, s Scelta, e Esito, provider, modello string, usatoModello bool) plugincontract.Finding {
	sev := f.Severity
	if !sev.Valid() {
		sev = plugincontract.SeverityInfo
	}
	if e.Confermato && p.AlzaGravita {
		sev = findingkit.PerRank(sev.Rank() + 1)
	}

	ctrl := etichettaControllo(e.Controllo)
	origine := findingkit.Tronca(f.Title, 120)
	var titolo string
	switch e.Esito {
	case esitoConfermato:
		titolo = fmt.Sprintf("PoC confermata (%s): %s", ctrl, origine)
	case esitoNonEseg:
		titolo = fmt.Sprintf("PoC non eseguita (%s): %s", ctrl, origine)
	default:
		titolo = fmt.Sprintf("PoC non confermata (%s): %s", ctrl, origine)
	}

	evidence := map[string]any{
		"poc":                 pocTesto(s),
		"controllo":           e.Controllo,
		"esito":               e.Esito,
		"confermato":          e.Confermato,
		"eseguito":            e.Eseguito,
		"origine_kind":        f.Kind,
		"origine_key":         f.Key,
		"origine_fingerprint": f.Fingerprint(),
		"origine_severity":    string(f.Severity),
		"generato_da_modello": s.DalModello && usatoModello,
		"provider":            provider,
	}
	if len(e.Prova) > 0 {
		evidence["prova"] = e.Prova
	}
	if e.Motivo != "" {
		evidence["motivo"] = findingkit.Tronca(e.Motivo, 300)
	}
	if e.Bersaglio != "" {
		evidence["bersaglio"] = e.Bersaglio
	}
	if modello != "" && usatoModello {
		evidence["model"] = modello
	}

	dettaglio := pocTesto(s)
	if e.Motivo != "" {
		if dettaglio != "" {
			dettaglio += "\n"
		}
		dettaglio += "Esito: " + e.Esito + " (" + findingkit.Tronca(e.Motivo, 200) + ")"
	}

	return plugincontract.Finding{
		Asset:    f.Asset,
		Kind:     KindVerificato,
		Key:      ctrl + "/" + f.Fingerprint(),
		Severity: sev,
		Title:    titolo,
		Detail:   findingkit.Tronca(dettaglio, 1000),
		Port:     f.Port,
		Protocol: f.Protocol,
		Evidence: evidence,
	}
}
