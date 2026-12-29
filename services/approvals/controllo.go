package approvals

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
)

// Annulla chiude le richieste aperte di un run che non può più proseguire.
func (s *Servizio) Annulla(runID uint, motivo string) {
	if err := s.Store.annullaRun(runID, motivo); err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("annullamento delle approvazioni del run %d", runID))
	}
}

// DopoAttesa è chiamata quando un run si ferma WAITING: se una sua
// richiesta è già stata decisa (mentre il resto del run finiva), il run
// prosegue subito.
func (s *Servizio) DopoAttesa(runID uint) {
	da, err := s.Store.daApplicare(runID)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("controllo delle approvazioni del run %d", runID))
		return
	}
	if len(da) > 0 {
		s.avvia(runID)
	}
}

// maxGiri limita quante volte di fila una prosecuzione riparte da sola
// (decisioni arrivate mentre il run proseguiva): oltre ci pensa il
// controllo periodico.
const maxGiri = 5

// avvia fa proseguire il run in background, una prosecuzione per run alla
// volta. Se mentre proseguiva è arrivata un'altra decisione (due nodi in
// attesa nello stesso run), riparte.
func (s *Servizio) avvia(runID uint) {
	if s.Prosegui == nil || runID == 0 {
		return
	}
	if _, gia := s.inCorso.LoadOrStore(runID, struct{}{}); gia {
		return
	}
	go func() {
		defer s.inCorso.Delete(runID)
		for range maxGiri {
			// Un ciclo con giri ancora in attesa della policy prosegue solo
			// quando sono decisi tutti: riparte da capo, e ogni decisione da
			// sola lo rifarebbe intero.
			if aperti, err := s.Store.giriInAttesa(runID); err != nil || aperti {
				if err != nil {
					logger.LogErrorWithLine(err, fmt.Sprintf("controllo delle approvazioni dei giri del run %d", runID))
				}
				return
			}
			if err := s.Prosegui(context.Background(), runID); err != nil {
				logger.LogInfo(fmt.Sprintf("approvazioni: il run %d non prosegue: %v", runID, err))
				return
			}
			da, err := s.Store.daApplicare(runID)
			if err != nil || len(da) == 0 {
				return
			}
		}
	}()
}

// maxScadutePerGiro limita le richieste chiuse per scadenza in un controllo.
const maxScadutePerGiro = 200

// Controlla chiude le richieste scadute e fa proseguire i run con una
// decisione da applicare. Gira all'avvio e poi periodicamente (Avvia).
func (s *Servizio) Controlla() {
	ids, err := s.Store.scadute(maxScadutePerGiro)
	if err != nil {
		logger.LogErrorWithLine(err, "lettura delle approvazioni scadute")
	}
	for _, id := range ids {
		ok, err := s.Store.decidi(id, model.ApprovalExpired, "scadenza", ViaScadenza, "", false)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("scadenza dell'approvazione %d", id))
			continue
		}
		if ok {
			if a, err := s.Store.Get(id); err == nil {
				logger.LogInfo(fmt.Sprintf("approvazione %d scaduta senza decisione, run %d", a.ID, a.RunID))
				s.avvia(a.RunID)
			}
		}
	}
	s.promemoriaPolicy()
	if s.InAttesa == nil {
		return
	}
	runs, err := s.InAttesa()
	if err != nil {
		logger.LogErrorWithLine(err, "lettura dei run in attesa")
		return
	}
	for _, r := range runs {
		s.DopoAttesa(r)
	}
}

// maxPromemoriaPerGiro limita quanti promemoria si mandano in un controllo.
const maxPromemoriaPerGiro = 100

// promemoriaPolicy manda, una volta sola, il promemoria delle richieste della
// policy vicine alla scadenza. Seleziona le pending con expires_at dentro la
// finestra d'anticipo e il flag ancora NULL; per ciascuna marca il flag con
// un UPDATE condizionato (RowsAffected==1) e solo se vince invia: così fra più
// istanze ne parte una sola, e comunque al massimo un promemoria per
// richiesta.
func (s *Servizio) promemoriaPolicy() {
	if s.Notifica == nil {
		return
	}
	anticipo, attivo := s.Notifica.Promemoria()
	if !attivo {
		return
	}
	ora := s.now()
	righe, err := s.Store.policyDaRicordare(ora, ora.Add(anticipo), maxPromemoriaPerGiro)
	if err != nil {
		logger.LogErrorWithLine(err, "lettura delle approvazioni della policy da ricordare")
		return
	}
	for _, a := range righe {
		ok, err := s.Store.segnaPromemoria(a.ID, ora)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("promemoria dell'approvazione %d", a.ID))
			continue
		}
		if ok {
			go s.Notifica.NotificaPromemoria(snapshotDaApproval(a))
		}
	}
}

// Avvia esegue Controlla subito e poi a ogni intervallo; ritorna la
// funzione che ferma il controllo.
func (s *Servizio) Avvia(intervallo time.Duration) func() {
	fine := make(chan struct{})
	var una sync.Once
	go func() {
		s.Controlla()
		t := time.NewTicker(intervallo)
		defer t.Stop()
		for {
			select {
			case <-fine:
				return
			case <-t.C:
				s.Controlla()
			}
		}
	}()
	return func() { una.Do(func() { close(fine) }) }
}
