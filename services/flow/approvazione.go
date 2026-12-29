package flow

import (
	"context"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/approvals"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/policy/nodo"
	"go-va-continous-scanner/services/runctx"
)

// Approvazioni è ciò che il flow usa di services/approvals per le
// approvazioni chieste dalla policy (passo 7). *approvals.Servizio la
// soddisfa; l'avvio la collega con UsaApprovazioni.
type Approvazioni interface {
	ChiediPerPolicy(ctx context.Context, r approvals.RichiestaPolicy) (approvals.EsitoPolicy, error)
	AnnullaPerPolicy(runID, nodoID uint, iterazione, motivo string) error
	AnnullaPolicyDelRun(runID uint, motivo string) error
}

// UsaApprovazioni collega il servizio delle approvazioni per le regole con
// esito "approvazione". Senza, un nodo che ne chiede una fallisce.
func (s *Service) UsaApprovazioni(a Approvazioni) { s.approvazioni = a }

// maxBersagliRiassunto sono i bersagli elencati nel riassunto per chi
// decide; maxConfigRiassunto i byte della config.
const (
	maxBersagliRiassunto = 50
	maxConfigRiassunto   = 1500
)

// approvazioneDelNodo gestisce una decisione EsitoApprovazione sul nodo n
// nel giro iterazione: lega la richiesta all'impronta della richiesta di
// policy (improntaPolicy) e chiede a services/approvals di ritrovarla o
// aprirla. Ritorna lo stato della richiesta per il registro e l'errore che
// ferma il nodo: nil se è approvata (il nodo parte), un'attesa se è aperta,
// il motivo se è rifiutata o scaduta. I bersagli si raccolgono qui anche
// se nessun controllo dei bersagli li guarda: sono ciò che si approva.
func (s *Service) approvazioneDelNodo(ctx context.Context, d policy.Decisione, motivo string, n model.Node, iterazione string, e pluginhost.Entry, in *plugincontract.Input, rc nodo.Raccolta, raccolti bool) (*dto.PolicyApproval, error) {
	if s.approvazioni == nil {
		return nil, fmt.Errorf("%s: la policy chiede un'approvazione (regola %s), ma questo server non gestisce le approvazioni: il nodo non parte", d.Motivo, d.Regola)
	}
	run, ok := runctx.RunDi(ctx)
	if !ok {
		return nil, fmt.Errorf("%s: la policy chiede un'approvazione (regola %s), che si dà solo a un nodo dentro un run", d.Motivo, d.Regola)
	}
	m := e.Manifest
	scrive := m.HasEffect(plugincontract.EffectWritesExternal)
	if !raccolti {
		var ingressi []nodo.Valore
		var incompleti bool
		if !scrive {
			ingressi, incompleti = nodo.ValoriDegliIngressi(in.Data, in.Config)
		}
		rc = nodo.Bersagli(in.Config, m.ConfigSchema, ingressi, incompleti)
	}
	// L'ingaggio del run e la sua versione entrano nell'impronta: un ingaggio
	// modificato (versione incrementata) o non più attivo dopo l'approvazione
	// la invalida (confused deputy temporale, §2.4). La versione si rilegge
	// ora: se l'ingaggio non si legge più, resta 0 e l'impronta cambia.
	var igVer uint
	if run.IngaggioID != 0 {
		if ig, e := s.risolviIngaggio(run.IngaggioID); e == nil && ig != nil {
			igVer = ig.Versione
		}
	}
	impronta, err := improntaPolicy(run.WorkflowID, n, m, e.Binario, iterazione, in.Config, rc, in.Data, scrive, run.IngaggioID, igVer)
	if err != nil {
		return nil, err
	}
	titolo := fmt.Sprintf("Policy: %s (%s)", n.Name, n.PluginID)
	if iterazione != "" {
		titolo += ", giro " + iterazione
	}
	es, err := s.approvazioni.ChiediPerPolicy(ctx, approvals.RichiestaPolicy{
		Run: run, NodoID: n.ID, Iterazione: iterazione,
		Titolo: titolo, Motivo: motivo, Regola: d.Regola, Impronta: impronta,
		Riassunto: run.Segreti.Maschera(riassuntoPolicy(d, motivo, n, iterazione, in.Config, rc, run.Lancio)),
	})
	if es.ID == 0 {
		return nil, err
	}
	pa := &dto.PolicyApproval{ID: es.ID, Stato: string(es.Stato), DecisaDa: es.DecisaDa}
	if !es.Scade.IsZero() {
		sc := es.Scade.UTC()
		pa.Scade = &sc
	}
	return pa, err
}

// annullaApprovazione chiude la richiesta di approvazione della policy
// ancora aperta per il nodo nel giro, se il run prosegue dopo un'attesa e
// la policy ora non la chiede più (regola tolta: il nodo parte senza; o
// ora nega). Senza run o servizio non fa nulla.
func (s *Service) annullaApprovazione(ctx context.Context, decisioni *decisioniDelRun, n model.Node, iterazione string, d policy.Decisione) {
	if s.approvazioni == nil || decisioni == nil || !decisioni.prosegue {
		return
	}
	run, ok := runctx.RunDi(ctx)
	if !ok {
		return
	}
	motivo := "la policy non chiede più l'approvazione: il nodo parte senza"
	if d.Esito == policy.EsitoNega {
		motivo = "la policy ora nega il nodo (regola " + d.Regola + ")"
	}
	if err := s.approvazioni.AnnullaPerPolicy(run.ID, n.ID, iterazione, motivo); err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: annullamento dell'approvazione della policy del nodo %d", run.ID, n.ID))
	}
}
