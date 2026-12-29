package agent

// La policy sulle chiamate agli strumenti (docs/DESIGN-POLICY.md §6, passo
// 4).
//
// Una chiamata dell'agente va al registry direttamente, non dall'hook prima
// dell'engine: qui si fa la stessa domanda a policy.Decidi, con la richiesta
// costruita come per un nodo (services/policy/nodo). Il soggetto è quello
// di chi ha lanciato il run, mai uno più ampio, e l'origine è
// policy.OrigineAgente: una regola può trattare diversamente ciò che sceglie
// un modello (§8). Il perimetro targets resta un restringimento in più:
// verificaArgomenti lo controlla prima, e la policy decide solo sulle
// chiamate che vi stanno dentro. Le finestre temporali delle regole (passo
// 7) si valutano all'ora di ogni chiamata.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
)

// DecisionePolicy è la decisione della policy su una chiamata, come resta
// nel passo della traccia: la stessa forma della decisione di un nodo nel
// run (dto.PolicyDecision).
type DecisionePolicy struct {
	// Esito è "consenti", "nega" o "approvazione".
	Esito string `json:"esito"`
	// Regola è l'ID della regola che ha deciso, "compatibilita" se nessuna
	// ha negato.
	Regola string `json:"regola"`
	// Motivo è leggibile e non contiene valori di segreti.
	Motivo string `json:"motivo"`
	// SoloRegistra: la chiamata è partita solo perché il team è in modalità
	// "registra" sui bersagli (dto.PolicyDecision).
	SoloRegistra bool `json:"solo_registra,omitempty"`
	// Netguard è la modalità degli ambiti passati allo strumento
	// (dto.PolicyDecision).
	Netguard string `json:"netguard,omitempty"`
}

// regoleDellaChiamata sono le regole con cui decidere una chiamata: quelle
// delle variabili d'ambiente, rilette a ogni chiamata come il flow le
// rilegge a ogni nodo, e quelle del DB (Executor.Policy), dalla memoria.
// Executor.regole, non esportato, le sostituisce solo nei test di questo
// package.
func (e *Executor) regoleDellaChiamata() *policy.Insieme {
	if e.regole != nil {
		return e.regole()
	}
	return policy.RegoleDa(e.Policy, helper.GetEnv)
}

// richiestaChiamata costruisce la richiesta per la chiamata allo strumento
// sv con la config config (gli argomenti del modello). Team, workflow e
// soggetto vengono dal run del contesto, il nodo è quello dell'agente se
// l'engine l'ha messo nel contesto (runctx.NodoDi); senza run (i test,
// POST /api/plugins/execute) soggetto e team restano vuoti, come per il
// flow. I bersagli, se guardaBersagli, sono le destinazioni già lette da
// verificaArgomenti (esitoArgomenti.Bersagli: host, indirizzi e reti, già
// letti con policy.BersaglioDi);
// fuori e forseAltri sono quelli di nodo.Bersagli, e oltre il tetto la
// richiesta è BersagliIncompleti.
func richiestaChiamata(ctx context.Context, sv strumentoValido, config json.RawMessage, destinazioni []string, guardaBersagli bool) (r policy.Richiesta, fuori int, forseAltri bool) {
	c := nodo.Chiamata{PluginID: sv.PluginID, Manifest: sv.Manifest, Config: config, Origine: policy.OrigineAgente}
	if n, ok := runctx.NodoDi(ctx); ok {
		c.NodoID = n.ID
	}
	r = nodo.Richiesta(ctx, c)
	if guardaBersagli {
		rc := nodo.Bersagli(nil, nil, nodo.Host(destinazioni), false)
		rc.Nella(&r)
		fuori, forseAltri = rc.Fuori, rc.ForseAltri
	}
	return r, fuori, forseAltri
}

// decidiChiamata fa decidere alla policy la chiamata e ritorna la decisione
// per la traccia (con il motivo del registro, che dice anche i bersagli
// rimasti fuori dal tetto), gli ambiti da passare allo strumento
// (nodo.NetScope, nil senza) e l'errore che la ferma, nil se parte.
func (e *Executor) decidiChiamata(ctx context.Context, sv strumentoValido, config json.RawMessage, destinazioni []string) (DecisionePolicy, *plugincontract.NetScope, error) {
	regole := e.regoleDellaChiamata()
	r, fuori, forseAltri := richiestaChiamata(ctx, sv, config, destinazioni, regole.GuardaBersagli())
	// Le finestre delle regole si valutano all'ora della chiamata, non a
	// quella in cui è partito il nodo dell'agente: un turno lungo che entra
	// in una finestra si ferma lì.
	if e.orologio != nil {
		r.Quando = nodo.Ora(e.orologio())
	}
	if en, ok := e.inner.Get(sv.PluginID); ok {
		r.SenzaAmbiti = en.SenzaAmbiti
	}
	d := regole.Decidi(r)
	scope := nodo.NetScope(d)
	reg := DecisionePolicy{Esito: string(d.Esito), Regola: d.Regola, Motivo: nodo.MotivoConTetto(d.Motivo, fuori, forseAltri), SoloRegistra: d.SoloRegistra}
	if scope != nil {
		reg.Netguard = scope.Mode
	}
	return reg, scope, esitoDellaChiamata(d)
}

// esitoDellaChiamata traduce la decisione nell'errore che ferma la
// chiamata, nil se parte. Un'approvazione (passo 7) è una negazione: un
// agente non può sospendere un turno a metà per aspettare una persona, e
// nemmeno riprenderlo dopo. Chi vuole quella verifica lancia il plugin in
// un workflow, dove il nodo aspetta l'approvazione. Un esito sconosciuto
// ferma la chiamata invece di farla partire.
func esitoDellaChiamata(d policy.Decisione) error {
	switch d.Esito {
	case policy.EsitoConsenti:
		return nil
	case policy.EsitoNega:
		return errors.New(d.Motivo)
	case policy.EsitoApprovazione:
		return fmt.Errorf("%s: la chiamata richiede un'approvazione, che l'agente non può aspettare: lancia il plugin in un workflow, dove il nodo attende la decisione", d.Motivo)
	}
	return fmt.Errorf("la policy ha dato l'esito %q (regola %s), che questa versione non gestisce: la chiamata non parte", d.Esito, d.Regola)
}
