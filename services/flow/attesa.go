package flow

// Run in attesa (WAITING).
//
// Un nodo può mettere il run in attesa invece di fallire (vedi inAttesa in
// engine.go): oggi approval-gate@builtin, che aspetta l'approvazione di una
// persona, e il gancio prima di un nodo per cui una regola di policy chiede
// un'approvazione (policy.go, approvazioneDelNodo), anche dentro un ciclo
// (attesaNeiCicli). Le regole:
//
//   - il run finisce WAITING, con gli esiti salvati come per un run
//     concluso, e così resta anche dopo un riavvio del server (ChiudiRunInterrotti
//     chiude solo RUNNING e PENDING): nessuna goroutine aspetta per ore, e
//     né il timeout del nodo né quello del run contano durante l'attesa;
//   - quando arriva la decisione, Prosegui fa ripartire LO STESSO run: lo
//     porta da WAITING a RUNNING (una volta sola, anche con due decisioni
//     concorrenti) e lo riesegue con le regole della ripresa, sui suoi
//     stessi esiti. Il nodo in attesa si riesegue e trova la decisione; ciò
//     che non dipende da lui si riusa; i nodi barriera (finding-events), che
//     durante l'attesa non sono partiti, girano ora;
//   - il grafo deve essere ancora quello del run (ImprontaGrafo): un
//     workflow cambiato durante l'attesa chiude il run come FAILED e annulla
//     le richieste ancora aperte;
//   - i finding: alla pausa si registrano come visti ma non si risolve
//     nulla (il run non è SUCCESS); alla fine del run proseguito, i nodi
//     eseguiti prima della pausa contano come eseguiti da questo run.

import (
	"context"
	"fmt"
	"strings"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// OnAttesa imposta chi avvisare quando un run si ferma WAITING: lo usa il
// servizio delle approvazioni per far proseguire subito un run la cui
// decisione è arrivata prima che il run finisse di fermarsi.
func (s *Service) OnAttesa(f func(runID uint)) { s.dopoAttesa = f }

// OnAnnullaAttesa imposta chi avvisare quando un run in attesa non può più
// proseguire (workflow cambiato): le richieste aperte vanno annullate.
func (s *Service) OnAnnullaAttesa(f func(runID uint, motivo string)) { s.annullaAttesa = f }

// Prosegui fa proseguire un run WAITING. Se il run non esiste l'errore è
// gorm.ErrRecordNotFound; se non è in attesa (già proseguito, concluso), un
// *RipresaError.
func (s *Service) Prosegui(ctx context.Context, runID uint) (*dto.RunResponse, error) {
	var run model.WorkflowRun
	err := s.db.Preload("NodeRuns", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).First(&run, runID).Error
	if err != nil {
		return nil, err
	}
	if run.Status != model.RunWaiting {
		return nil, &RipresaError{fmt.Sprintf("il run %d è %s: prosegue solo un run in attesa", run.ID, run.Status)}
	}
	wf, err := s.load(run.WorkflowID)
	if err != nil {
		return nil, err
	}
	if ImprontaGrafo(*wf) != run.GraphHash {
		motivo := fmt.Sprintf("il workflow è cambiato mentre il run %d era in attesa: la decisione è registrata, ma il run non può proseguire su un grafo diverso. Esegui di nuovo il workflow", run.ID)
		res := s.db.Model(&model.WorkflowRun{}).Where("id = ? AND status = ?", run.ID, model.RunWaiting).
			Updates(map[string]any{"status": model.RunFailed, "error": motivo})
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 1 && s.annullaAttesa != nil {
			s.annullaAttesa(run.ID, motivo)
		}
		return nil, &RipresaError{motivo}
	}

	// Da WAITING a RUNNING in un colpo solo: con due decisioni (o una
	// decisione e la scadenza) nello stesso istante il run prosegue una
	// volta.
	res := s.db.Model(&model.WorkflowRun{}).Where("id = ? AND status = ?", run.ID, model.RunWaiting).
		Updates(map[string]any{"status": model.RunRunning, "error": ""})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, &RipresaError{fmt.Sprintf("il run %d sta già proseguendo", run.ID)}
	}
	run.Status = model.RunRunning

	precedenti := make([]NodeResult, 0, len(run.NodeRuns))
	for _, nr := range run.NodeRuns {
		if r, ok := risultatoSalvato(nr); ok {
			precedenti = append(precedenti, r)
		}
	}
	return s.eseguiRun(ctx, wf, avvio{precedenti: precedenti, esistente: &run})
}

// InAttesa elenca i run WAITING, dal più vecchio: all'avvio e a ogni
// controllo periodico il servizio delle approvazioni guarda se qualcuno ha
// una decisione da applicare.
func (s *Service) InAttesa() ([]uint, error) {
	var ids []uint
	err := s.db.Model(&model.WorkflowRun{}).Where("status = ?", model.RunWaiting).Order("id").Pluck("id", &ids).Error
	return ids, err
}

// maxCatena limita quanti run della catena ResumedFrom si risalgono: una
// catena più lunga è già un'anomalia, e la ricerca resta comunque corretta
// per le riprese recenti.
const maxCatena = 50

// catena è il run seguito da quelli che riprende, dal più recente.
func (s *Service) catena(run model.WorkflowRun) []uint {
	out := []uint{run.ID}
	prossimo := run.ResumedFrom
	for prossimo != nil && len(out) < maxCatena {
		var r model.WorkflowRun
		if err := s.db.Select("id", "resumed_from").First(&r, *prossimo).Error; err != nil {
			break
		}
		out = append(out, r.ID)
		prossimo = r.ResumedFrom
	}
	return out
}

// propriEsiti riporta agli esiti salvati prima della pausa i nodi che
// l'engine ha riusato: Riusato torna quello salvato (vero solo per ciò che il
// run aveva a sua volta ripreso da un altro run), e la durata e la decisione
// della policy sono quelle vere.
func propriEsiti(risultati, precedenti []NodeResult) {
	prima := make(map[string]NodeResult, len(precedenti))
	for _, p := range precedenti {
		prima[fmt.Sprintf("%d/%s", p.NodeID, p.Iterazione)] = p
	}
	for i := range risultati {
		r := &risultati[i]
		if !r.Riusato {
			continue
		}
		if p, ok := prima[fmt.Sprintf("%d/%s", r.NodeID, r.Iterazione)]; ok {
			r.Riusato = p.Riusato
			r.Durata = p.Durata
			r.Policy = p.Policy
		}
	}
}

// motivoAttesa è l'errore del run WAITING: cosa aspettano i nodi in attesa.
func motivoAttesa(risultati []NodeResult) string {
	var motivi []string
	for _, r := range risultati {
		if r.Status == model.RunWaiting && r.Err != nil {
			motivi = append(motivi, r.Err.Error())
		}
	}
	if len(motivi) == 0 {
		return "in attesa"
	}
	return strings.Join(motivi, "; ")
}
