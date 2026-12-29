package flow

// Ripresa di un run fallito o interrotto.
//
// POST /api/runs/:runId/resume crea un run NUOVO, legato al precedente da
// ResumedFrom, che riusa gli esiti riusciti del run ripreso e riesegue il
// resto. Le regole:
//
//   - si riprende solo un run FAILED (anche quelli che un riavvio del server
//     ha lasciato a metà: all'avvio vengono chiusi come FAILED, vedi
//     ChiudiRunInterrotti), e solo se il grafo del workflow è ancora quello
//     del run (stessa impronta, vedi ImprontaGrafo);
//   - un nodo fuori dai cicli è riusato se nel run ripreso era SUCCESS e tutti
//     i nodi a monte sono "stabili": riusati, o saltati con ingressi stabili
//     (un nodo saltato si rivaluta, e con gli stessi ingressi resta saltato).
//     Un nodo fallito, mai eseguito o a valle di uno rieseguito si riesegue;
//   - un ciclo si riusa solo intero: l'iteratore è riusato, il ciclo era
//     completo (tutti i giri e i collettori senza errori, vedi
//     NodeResult.CicloCompleto) e i rami esterni che vi entrano sono stabili.
//     Altrimenti il ciclo riparte da capo, con gli elementi dell'iteratore
//     riusato. Un ciclo a metà non si riprende a metà;
//   - finding: le uscite riusate contano come viste (un finding che riportano
//     resta aperto, e se il run ripreso era stato interrotto prima di salvarli
//     vengono salvati ora), ma non sono un controllo fresco: un nodo riusato
//     non risolve mai i suoi finding, anche se la ripresa riesce. Risolvono
//     solo i nodi eseguiti davvero.
//
// La ripresa è solo manuale: il cron lancia sempre run completi.

import (
	"context"
	"fmt"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// MotivoRiavvio è l'errore dei run che un riavvio del server ha interrotto.
const MotivoRiavvio = "interrotto dal riavvio del server"

// RipresaError spiega perché un run non si può riprendere. Il controller la
// traduce in 409.
type RipresaError struct{ Motivo string }

func (e *RipresaError) Error() string { return e.Motivo }

// Riprendi crea un nuovo run del workflow del run indicato, riusando ciò che
// quel run ha completato. Se il run non esiste l'errore è
// gorm.ErrRecordNotFound; se non si può riprendere, un *RipresaError.
func (s *Service) Riprendi(ctx context.Context, runID uint) (*dto.RunResponse, error) {
	var prev model.WorkflowRun
	err := s.db.Preload("NodeRuns", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).First(&prev, runID).Error
	if err != nil {
		return nil, err
	}
	switch prev.Status {
	case model.RunFailed:
	case model.RunRunning, model.RunPending:
		return nil, &RipresaError{fmt.Sprintf("il run %d è ancora in corso: si può riprendere solo un run fallito", prev.ID)}
	case model.RunWaiting:
		// Un run in attesa prosegue da sé quando arriva la decisione:
		// riprenderlo a mano aprirebbe un secondo run sulla stessa attesa.
		return nil, &RipresaError{fmt.Sprintf("il run %d è in attesa di approvazione: approva o rifiuta dalla pagina Approvazioni, e il run prosegue da solo", prev.ID)}
	default:
		return nil, &RipresaError{fmt.Sprintf("il run %d è %s: si può riprendere solo un run fallito", prev.ID, prev.Status)}
	}

	wf, err := s.load(prev.WorkflowID)
	if err != nil {
		return nil, err
	}
	if prev.OutputPruned {
		return nil, &RipresaError{fmt.Sprintf("il run %d è vecchio e il suo output è stato tolto dalla pulizia: va eseguito di nuovo da capo", prev.ID)}
	}
	if prev.GraphHash == "" {
		return nil, &RipresaError{fmt.Sprintf("il run %d non ha l'impronta del grafo (è precedente alla ripresa dei run): va eseguito di nuovo da capo", prev.ID)}
	}
	if ImprontaGrafo(*wf) != prev.GraphHash {
		return nil, &RipresaError{fmt.Sprintf("il workflow è cambiato dopo il run %d (nodi, plugin, config o collegamenti): "+
			"riprenderlo mescolerebbe risultati di due grafi diversi. Esegui di nuovo il workflow", prev.ID)}
	}

	precedenti := make([]NodeResult, 0, len(prev.NodeRuns))
	for _, nr := range prev.NodeRuns {
		if r, ok := risultatoSalvato(nr); ok {
			precedenti = append(precedenti, r)
		}
	}
	// La ripresa gira sullo stesso bersaglio: i valori del run ripreso, non
	// quelli di oggi.
	valori, err := valoriDelRun(&prev)
	if err != nil {
		return nil, err
	}
	// Senza chi la lancia nel contesto, la ripresa è del lancio del run
	// ripreso.
	return s.esegui(ctx, wf, &prev.ID, precedenti, valori, prev.Lancio)
}

// ChiudiRunInterrotti segna come FAILED i run rimasti RUNNING o PENDING: all'
// avvio del server nessun run può essere davvero in corso, sono quelli che
// lo spegnimento ha interrotto. Così risultano falliti invece che eterni, e
// si possono riprendere. Ritorna quanti ne ha chiusi.
func (s *Service) ChiudiRunInterrotti() (int64, error) {
	res := s.db.Model(&model.WorkflowRun{}).
		Where("status IN ?", []model.RunStatus{model.RunRunning, model.RunPending}).
		Updates(map[string]any{"status": model.RunFailed, "error": MotivoRiavvio})
	return res.RowsAffected, res.Error
}
