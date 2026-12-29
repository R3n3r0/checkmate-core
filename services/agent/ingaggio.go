package agent

// Fonte autorevole dei target dell'agente (docs/DESIGN-AUDIT-PRODOTTO.md §1.7).
//
// La config "targets" del nodo è la buona fede dell'operatore. Quando il run è
// legato a un ingaggio (runctx.Run.IngaggioID != 0), la fonte autorevole dei
// target diventa il PERIMETRO APPROVATO dell'ingaggio: il perimetro effettivo
// dell'agente è l'intersezione fra la config e il perimetro dell'ingaggio
// (tetto), mai più ampio del tetto. Ogni chiamata a uno strumento passa comunque
// dal controllo del perimetro (verificaArgomenti) e dalla policy, ma con questo
// restringimento una tool call verso un host che sta nella config e NON
// nell'ingaggio viene rifiutata prima ancora di arrivare al plugin.
//
// Il tetto si legge dalla Decisione.Netguard già calcolata dalla policy per il
// nodo dell'agente e proiettata in Input.NetScope (services/flow/stato.go): lo
// stadio dell'ingaggio di policy.Decidi (services/policy/ingaggio.go) vi mette il
// perimetro dell'ingaggio, sempre in modalità applica. Così non serve un
// secondo accesso allo store degli ingaggi e il perimetro dell'agente coincide
// con l'ambito che netguard impone a runtime alle connessioni che il plugin
// decide da sé.
//
// Fuori da un run o senza ingaggio (IngaggioID 0: POST /api/plugins/execute, i
// test, i run non legati) non cambia nulla: comportamento storico, identico a
// prima dell'ingaggio.

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// limitaPerimetroAllIngaggio restringe il perimetro dell'agente al tetto
// dell'ingaggio del run, quando il run vi è legato (§1.7). Modifica cv.perimetro
// in loco. FAIL-CLOSED: un run legato a un ingaggio il cui tetto non arriva
// (NetScope assente o senza voci, o nessun target della config vi rientra)
// ferma l'esecuzione invece di lasciare l'agente agire fuori dal perimetro
// approvato.
func (e *Executor) limitaPerimetroAllIngaggio(ctx context.Context, cv *configValida, scope *plugincontract.NetScope) error {
	run, ok := runctx.RunDi(ctx)
	if !ok || run.IngaggioID == 0 {
		return nil
	}
	tetto, err := tettoDaScope(scope)
	if err != nil {
		return fmt.Errorf("agente: il run è legato all'ingaggio %d ma il suo perimetro non è disponibile (%w): l'agente non parte", run.IngaggioID, err)
	}
	cv.perimetro = cv.perimetro.LimitaAlTetto(tetto)
	if len(cv.perimetro.voci) == 0 {
		return fmt.Errorf("agente: nessuna delle destinazioni della config rientra nel perimetro dell'ingaggio %d: non c'è nulla che l'agente possa verificare entro il perimetro approvato", run.IngaggioID)
	}
	return nil
}

// tettoDaScope legge il tetto (il perimetro dell'ingaggio) dalle voci di
// Input.NetScope, rilette con policy.OpzioniPerimetro: le stesse opzioni con cui
// l'ingaggio le ha validate, così la rilettura è un round-trip. Un NetScope
// assente o senza voci è un errore (fail-closed): un nodo legato a un ingaggio
// deve portarne il perimetro.
func tettoDaScope(scope *plugincontract.NetScope) ([]policy.Modello, error) {
	if scope == nil || len(scope.Targets) == 0 {
		return nil, fmt.Errorf("NetScope senza voci")
	}
	out := make([]policy.Modello, 0, len(scope.Targets))
	for _, v := range scope.Targets {
		m, err := policy.ParseModello(v, policy.OpzioniPerimetro)
		if err != nil {
			return nil, fmt.Errorf("voce %q del perimetro non valida: %w", v, err)
		}
		out = append(out, m)
	}
	return out, nil
}
