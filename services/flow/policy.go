package flow

// Decisione della policy prima di ogni nodo (docs/DESIGN-POLICY.md §6,
// passo 3).
//
// Il gancio prima (stato.go) costruisce una policy.Richiesta dal run, dal
// nodo, dal manifest e dagli ingressi (con services/policy/nodo, che usa
// anche l'agente per i suoi strumenti), chiede policy.Decidi con le regole
// delle variabili d'ambiente e del DB (Service.regole, passo 5) e registra
// la decisione qui, per nodo e giro. Il service la ritrova quando salva il
// NodeRun. Senza regole che negano si consente in modalità di
// compatibilità. SpiegaPolicy fa la stessa domanda per ogni nodo di un
// workflow senza lanciarlo.

import (
	"context"
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
)

// RegolaConfig è la regola di una previsione per un nodo la cui config non
// si può passare al plugin (una chiave doppia, nodo.ChiaviCanoniche): al
// lancio fallirebbe prima della policy.
const RegolaConfig = "config"

// PrefissoPrevisione apre il motivo di una decisione di SpiegaPolicy.
const PrefissoPrevisione = "previsione, calcolata sulla config del nodo con i parametri di default e senza gli ingressi: "

// NotaFinestre chiude il motivo di una previsione quando qualche regola ha
// finestre temporali: la decisione vale per l'ora indicata, e al lancio
// conta l'ora in cui ogni nodo parte.
const NotaFinestre = " (finestre valutate alle %s UTC, l'ora della previsione: al lancio conta l'ora in cui parte il nodo)"

// NotaIngressi chiude il motivo di una previsione del controllo dei
// bersagli: la previsione vede solo i bersagli della config.
const NotaIngressi = " (gli ingressi si controllano al lancio)"

// SpiegaPolicy dice cosa deciderebbe la policy su ogni nodo del workflow id
// se partisse ora, lanciato da lancio (soggetto e origine). È una
// previsione: la richiesta è quella dell'hook prima, ma con la config
// salvata (i parametri ai loro default, se si risolvono senza valori) e
// senza ingressi, quindi senza i bersagli e i segreti che un nodo riceve a
// runtime dai nodi a monte; il motivo lo dice, e per il controllo dei
// bersagli (regola "bersagli:<team>" o "bersagli:lancio:<team>")
// aggiunge NotaIngressi: i bersagli
// guardati sono quelli della sola config. Le finestre temporali delle regole
// si valutano all'ora attuale (Service.adesso), e se qualche regola ne ha il
// motivo lo dice (NotaFinestre). Non registra nulla.
func (s *Service) SpiegaPolicy(id uint, lancio runctx.Lancio) (*dto.WorkflowPolicyPreview, error) {
	wf, err := s.load(id)
	if err != nil {
		return nil, err
	}
	grafo := *wf
	if defs, err := parametriDi(wf); err == nil {
		if valori, err := RisolviParametri(defs, nil); err == nil {
			if g, err := conParametri(wf, valori); err == nil {
				grafo = g
			}
		}
	}
	regole := s.regole()
	ora := s.adesso().UTC()
	notaOra := ""
	if regole.HaFinestre() {
		notaOra = fmt.Sprintf(NotaFinestre, ora.Format("2006-01-02 15:04"))
	}
	// Con un ingaggio legato, la previsione include il suo stadio (perimetro,
	// finestre, soglia d'intrusività): un nodo fuori perimetro è negato, uno
	// oltre la soglia chiede un'approvazione. Fail-closed come al lancio: se
	// l'ingaggio non si legge, ogni nodo è negato.
	var ig *policy.Ingaggio
	if lancio.IngaggioID != 0 {
		g, e := s.risolviIngaggio(lancio.IngaggioID)
		if e != nil {
			return previsioneIngaggioRotto(grafo, lancio, lancio.IngaggioID, e), nil
		}
		ig = g
	}
	out := &dto.WorkflowPolicyPreview{WorkflowID: wf.ID, Origine: lancio.Origine, Items: []dto.NodePolicyPreview{}}
	for _, n := range grafo.Nodes {
		e, _ := s.registry.Get(n.PluginID)
		m := e.Manifest
		config, err := nodo.ChiaviCanoniche(configDelNodo(n), m.ConfigSchema)
		if err != nil {
			// Al lancio il nodo fallirebbe prima della policy, con lo stesso
			// errore.
			out.Items = append(out.Items, dto.NodePolicyPreview{
				NodeID: n.ID, NodeName: n.Name, PluginID: n.PluginID,
				PolicyDecision: dto.PolicyDecision{Esito: string(policy.EsitoNega), Regola: RegolaConfig, Motivo: PrefissoPrevisione + err.Error()},
			})
			continue
		}
		r := nodo.Richiesta(context.Background(), nodo.Chiamata{WorkflowID: wf.ID, NodoID: n.ID, PluginID: n.PluginID, Manifest: m, Config: config, SenzaAmbiti: e.SenzaAmbiti, Ora: ora})
		r.WorkflowTeam, r.Soggetto, r.Origine = wf.Team, lancio.Soggetto, lancio.Origine
		r.IngaggioID, r.Ingaggio = lancio.IngaggioID, ig
		var rc nodo.Raccolta
		if regole.GuardaBersagli() || ig != nil {
			rc = nodo.Bersagli(config, m.ConfigSchema, nil, false)
			rc.Nella(&r)
		}
		d := regole.Decidi(r)
		motivo := PrefissoPrevisione + rc.Motivo(d.Motivo)
		if strings.HasPrefix(d.Regola, policy.PrefissoRegolaBersagli) {
			motivo += NotaIngressi
		}
		motivo += notaOra
		out.Items = append(out.Items, dto.NodePolicyPreview{
			NodeID: n.ID, NodeName: n.Name, PluginID: n.PluginID,
			PolicyDecision: dto.PolicyDecision{Esito: string(d.Esito), Regola: d.Regola, Motivo: motivo, SoloRegistra: d.SoloRegistra, Netguard: modoNetguard(d)},
		})
	}
	return out, nil
}

// previsioneIngaggioRotto è la previsione quando l'ingaggio legato non si
// legge: ogni nodo è negato, come il fail-closed totale del lancio
// (decidiNodoConBersagli). Non si agisce fuori da un perimetro confermato.
func previsioneIngaggioRotto(grafo model.Workflow, lancio runctx.Lancio, id uint, cause error) *dto.WorkflowPolicyPreview {
	motivo := fmt.Sprintf("%sl'ingaggio #%d del run non si legge (fail-closed): %v", PrefissoPrevisione, id, cause)
	regola := fmt.Sprintf("%s%d", policy.PrefissoRegolaIngaggio, id)
	out := &dto.WorkflowPolicyPreview{WorkflowID: grafo.ID, Origine: lancio.Origine, Items: []dto.NodePolicyPreview{}}
	for _, n := range grafo.Nodes {
		out.Items = append(out.Items, dto.NodePolicyPreview{
			NodeID: n.ID, NodeName: n.Name, PluginID: n.PluginID,
			PolicyDecision: dto.PolicyDecision{Esito: string(policy.EsitoNega), Regola: regola, Motivo: motivo},
		})
	}
	return out
}
