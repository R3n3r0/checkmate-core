// finding-filter applica regole di soppressione e di rischio accettato ai
// finding prodotti a monte: sopprime quelli accettati (con motivo e
// scadenza), cambia la gravità o aggiunge etichette, e passa la lista filtrata
// ai nodi a valle (alert, notify, risk-score...).
//
// Proprietà dei finding: la lista filtrata esce sulla porta "kept", NON su
// "findings". L'host legge i finding solo dalla porta findings, e un nodo che
// la emette diventa proprietario delle impronte che contiene. Se il filtro
// emettesse lì la lista filtrata:
//   - i finding soppressi risulterebbero "non visti" da questo nodo, e quelli
//     di cui il filtro fosse proprietario verrebbero risolti come se fossero
//     stati corretti;
//   - un finding con gravità alzata passerebbe al filtro (a parità di impronta
//     vince la gravità più alta), che da quel momento ne deciderebbe la
//     risoluzione anche nei run in cui lo scanner a monte non ha guardato;
//   - una gravità abbassata non arriverebbe mai allo storico (vince la più alta,
//     quella dello scanner).
//
// Con "kept" lo storico dell'host resta quello degli scanner: la soppressione
// è una vista per i nodi a valle, non una modifica dello storico.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

// adesso è l'orologio; i test lo sostituiscono.
var adesso = func() time.Time { return time.Now().UTC() }

type findingFilter struct{}

func (findingFilter) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "finding-filter",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryTransform,
		Description: "Applica le eccezioni decise dal team prima di report e ticket: nasconde un rischio accettato fino a una scadenza, cambia la gravità o aggiunge etichette. Ogni regola richiede un motivo. I nodi successivi ricevono la lista filtrata sull'uscita kept; lo storico dei finding non cambia.",
		// none: applica le regole della config ai finding in ingresso, senza rete
		// né letture dallo storico dell'host.
		Effects: []plugincontract.Effect{plugincontract.EffectNone},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "rules":{"type":"string","title":"Regole","format":"textarea","description":"Lista JSON: {match: {kind, key, asset, severity, min_severity, max_severity}, action: suppress|set_severity|tag, severity, tags, reason (obbligatorio), expires (AAAA-MM-GG, obbligatorio per suppress), owner}"}
  }
}`),
		Inputs: append(findingkit.Ingressi("Finding da filtrare"),
			plugincontract.Port{Name: "rules", Type: "rules", Description: "Regole prodotte da un altro nodo (es. vex_rules di csaf-advisory), validate come quelle della config e applicate dopo di esse"}),
		Outputs: []plugincontract.Port{
			{Name: "kept", Type: plugincontract.TypeFindings, Description: "La lista filtrata, per i nodi a valle (non è ingerita dall'host come finding di questo nodo)"},
			{Name: "suppressed", Type: "suppressed", Description: "I finding soppressi, con regola, motivo, owner e scadenza"},
			{Name: "expired_rules", Type: "rules", Description: "Le regole scadute (non applicate), con i finding a cui si sarebbero applicate. Assente se non ce ne sono"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"esito", "asset", "kind", "key", "severity", "reason", "expires"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Rischio accettato con scadenza",
				Description: "Il vecchio server legacy.example.com ha ancora TLS 1.0 e verrà dismesso: i suoi finding tls-protocol non aprono ticket fino al 30 giugno 2027. Dopo la scadenza la regola smette di valere e compare in expired_rules.",
				Config:      json.RawMessage(`{"rules":"[{\"match\":{\"kind\":\"tls-protocol\",\"asset\":\"legacy.example.com\"},\"action\":\"suppress\",\"reason\":\"Server in dismissione, sostituito entro giugno 2027 (change CHG-1234)\",\"expires\":\"2027-06-30\",\"owner\":\"team-infra\"}]"}`),
				Chain:       []string{"tls-check", "finding-filter", "jira-ticket"},
			},
			{
				Title:       "Gravità più bassa in laboratorio",
				Description: "Le porte aperte sugli host *.lab.example.com contano come low nel report: sono ambienti isolati. Lo storico mantiene la gravità dello scanner.",
				Config:      json.RawMessage(`{"rules":"[{\"match\":{\"kind\":\"open-port\",\"asset\":\"*.lab.example.com\"},\"action\":\"set_severity\",\"severity\":\"low\",\"reason\":\"Rete di laboratorio isolata, senza dati reali\",\"owner\":\"team-lab\"}]"}`),
				Chain:       []string{"nmap-scan", "finding-filter", "markdown-report", "notify"},
			},
			{
				Title:       "Etichettare le CVE gravi in produzione",
				Description: "Le CVE high e critical sugli host di produzione ricevono le etichette prod e priorita-alta, che chi legge il report o il ticket vede subito.",
				Config:      json.RawMessage(`{"rules":"[{\"match\":{\"kind\":\"cve\",\"asset\":\"*.prod.example.com\",\"min_severity\":\"high\"},\"action\":\"tag\",\"tags\":[\"prod\",\"priorita-alta\"],\"reason\":\"Asset di produzione esposti ai clienti\"}]"}`),
				Chain:       []string{"nmap-scan", "cve-lookup", "finding-filter", "github-issue"},
			},
		},
	}
}

func (findingFilter) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	regole, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if regole, err = regoleDaIngresso(regole, in.Data["rules"]); err != nil {
		return plugincontract.Output{}, err
	}
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che li produce")
	}
	e := Filtra(regole, r.Finding, adesso())

	soppressi := make([]any, 0, len(e.Soppressi))
	var righe []map[string]any
	for _, s := range e.Soppressi {
		m := findingkit.Mappa(s.Finding)
		for k, v := range s.Regola.descrivi() {
			m["suppressed_"+k] = v
		}
		soppressi = append(soppressi, m)
		righe = append(righe, map[string]any{
			"esito": "soppresso", "asset": s.Finding.Asset, "kind": s.Finding.Kind, "key": s.Finding.Key,
			"severity": string(s.Finding.Severity), "reason": s.Regola.Reason, "expires": s.Regola.Expires,
		})
	}
	var scadute []any
	for _, s := range e.Scadute {
		m := s.Regola.descrivi()
		m["would_match"] = s.Avrebbe
		m["match"] = s.Regola.Match
		scadute = append(scadute, m)
		righe = append(righe, map[string]any{
			"esito": "regola scaduta", "asset": strings.Join(s.Regola.Match.Asset, ", "),
			"kind": strings.Join(s.Regola.Match.Kind, ", "), "key": strings.Join(s.Regola.Match.Key, ", "),
			"reason": s.Regola.Reason, "expires": s.Regola.Expires,
		})
	}
	data := map[string]any{
		// Mai sulla porta findings: vedi il commento del package.
		"kept":       plugincontract.FindingsData(e.Tenuti),
		"suppressed": soppressi,
		"summary": map[string]any{
			"in": len(r.Finding), "kept": len(e.Tenuti), "suppressed": len(e.Soppressi),
			"expired_rules": len(e.Scadute), "discarded": r.Scartati,
		},
	}
	// Assente se vuota: così un nodo di alert collegato qui parte solo quando
	// c'è una regola da rivedere.
	if len(scadute) > 0 {
		data["expired_rules"] = scadute
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: data, Render: render}, nil
}

var Plugin plugincontract.Plugin = findingFilter{}

func main() { serve.Serve(Plugin) }
