package findings

import (
	"go-va-continous-scanner/model"
)

// aggiornaEsistenti scorre i finding visti dal run: aggiorna quelli già noti
// (registrando changed/reopened e i cambi di triage) e ritorna quelli mai
// visti, da creare. seen raccoglie i fingerprint visti, per la risoluzione.
func (r *registrazione) aggiornaEsistenti(c Collected, byFP map[string]*model.Finding, seen map[string]bool) ([]model.Finding, error) {
	var created []model.Finding
	for i, f := range c.Findings {
		row := toRow(f, r.workflowID, r.runID, r.now)
		row.NodeID = c.Nodes[i]
		row.Scope = r.ambito
		seen[row.Fingerprint] = true
		old, ok := byFP[row.Fingerprint]
		if !ok {
			created = append(created, row)
			continue
		}

		t, cambi := cambiFinding(old, row)
		updates, triageEvents := r.aggiornamentoFinding(old, row)
		r.triageEvents = append(r.triageEvents, triageEvents...)
		if err := r.tx.Model(&model.Finding{}).Where("id = ?", old.ID).Updates(updates).Error; err != nil {
			return nil, err
		}
		row.ID, row.FirstSeen = old.ID, old.FirstSeen
		// La transizione porta il triage com'è dopo il run: i nodi a valle
		// (finding-events) sanno se il finding è soppresso.
		row.TriageState, row.TriageReason, row.TriageExpiresAt, row.Assignee =
			old.TriageState, old.TriageReason, old.TriageExpiresAt, old.Assignee
		if v, ok := updates["triage_state"]; ok {
			row.TriageState = v.(model.TriageState)
			if row.TriageState == model.TriageNone {
				row.TriageReason, row.TriageExpiresAt = "", nil
			}
		}
		switch {
		case t == model.FindingEventReopened:
			r.trans = append(r.trans, Transizione{Tipo: t, Finding: row})
		case len(cambi) > 0:
			r.trans = append(r.trans, Transizione{Tipo: model.FindingEventChanged, Finding: row,
				GravitaPrecedente: old.Severity, Cambi: cambi})
		}
		if t != "" {
			r.evento(&row, t)
			if t == model.FindingEventReopened {
				r.stats.Reopened++
			} else {
				r.stats.Changed++
			}
		}
	}
	return created, nil
}

// cambiFinding confronta il finding noto old con la riga row appena vista e
// ritorna il tipo di evento (reopened se era risolto, changed se gravità o
// titolo cambiano) e l'elenco dei cambi. Un cambio delle sole evidenze non
// genera un evento ma entra comunque in cambi (in coda, dopo che il tipo è
// deciso).
func cambiFinding(old *model.Finding, row model.Finding) (model.FindingEventType, []string) {
	var t model.FindingEventType
	var cambi []string
	if old.Severity != row.Severity {
		cambi = append(cambi, CambioGravita)
	}
	if old.Title != row.Title {
		cambi = append(cambi, CambioTitolo)
	}
	switch {
	case old.Status == model.FindingResolved:
		t = model.FindingEventReopened
	case len(cambi) > 0:
		t = model.FindingEventChanged
	}
	// Le evidenze sono JSON con le chiavi in ordine (encoding/json): basta
	// confrontare le stringhe.
	if old.Evidence != row.Evidence {
		cambi = append(cambi, CambioEvidenze)
	}
	return t, cambi
}

// aggiornamentoFinding costruisce la mappa di update per un finding noto che
// il run ha rivisto, più gli eventi di triage che il run provoca. Il triage
// resta com'è (falso positivo e rischio accettato valgono anche quando un
// finding risolto ricompare), salvo due casi: un finding segnato come corretto
// che il run vede ancora torna preso in carico, e un rischio accettato la cui
// gravità sale torna da valutare. Vedi «Il triage» in 03-findings.md.
func (r *registrazione) aggiornamentoFinding(old *model.Finding, row model.Finding) (map[string]any, []model.FindingTriageEvent) {
	updates := map[string]any{
		"asset": row.Asset, "host": row.Host, "severity": row.Severity, "severity_rank": row.SeverityRank,
		"title": row.Title, "detail": row.Detail, "port": row.Port, "protocol": row.Protocol,
		"evidence": row.Evidence, "refs": row.References,
		"status": model.FindingOpen, "resolved_at": nil,
		"last_seen": r.now, "last_run_id": r.runID, "node_id": row.NodeID, "scope": r.ambito,
	}
	var triageEvents []model.FindingTriageEvent
	switch tr := statoEffettivo(old.TriageState, old.TriageExpiresAt, r.now); {
	case tr == model.TriageFixedPending:
		updates["triage_state"], updates["triage_updated_at"], updates["triage_updated_by"] =
			model.TriageAcknowledged, r.now, model.TriageSystemActor
		triageEvents = append(triageEvents, eventoSistema(old, model.TriageAcknowledged, model.TriageCauseSeenAgain, r.runID, r.now))
	case tr == model.TriageAcceptedRisk && row.SeverityRank > old.SeverityRank:
		for k, v := range resetTriage(r.now) {
			updates[k] = v
		}
		triageEvents = append(triageEvents, eventoSistema(old, model.TriageNone, model.TriageCauseEscalated, r.runID, r.now))
	}
	return updates, triageEvents
}

// creaNuovi inserisce i finding mai visti e registra l'evento new.
func (r *registrazione) creaNuovi(created []model.Finding) error {
	if len(created) == 0 {
		return nil
	}
	if err := r.tx.CreateInBatches(&created, chunk).Error; err != nil {
		return err
	}
	for i := range created {
		r.evento(&created[i], model.FindingEventNew)
		r.trans = append(r.trans, Transizione{Tipo: model.FindingEventNew, Finding: created[i]})
	}
	r.stats.New = len(created)
	return nil
}

// risolviSpariti chiude gli aperti che il run non ha riportato ma avrebbe
// potuto vedere. Un nodo che il run non ha eseguito non ha visto nulla: i suoi
// finding restano aperti. Senza informazioni sul nodo (finding vecchi o uscite
// senza NodeID) vale la regola per workflow. Un finding di un altro ambito
// l'ha visto un run su un altro bersaglio: questo run non dice nulla su di lui.
func (r *registrazione) risolviSpariti(existing []model.Finding, seen map[string]bool, ranNodes map[uint]bool, anyUnknown, soloNodi bool, current map[uint]bool) error {
	var gone, verified []uint
	for i := range existing {
		f := &existing[i]
		orphan := current != nil && !current[f.NodeID]
		ran := anyUnknown || f.NodeID == 0 || orphan || ranNodes[f.NodeID]
		if soloNodi {
			ran = f.NodeID != 0 && ranNodes[f.NodeID]
		}
		if f.Scope != r.ambito {
			ran = false
		}
		if f.Status == model.FindingOpen && !seen[f.Fingerprint] && ran {
			gone = append(gone, f.ID)
			r.evento(f, model.FindingEventResolved)
			// Il lavoro su un finding preso in carico o corretto è finito: il
			// triage torna a none (l'assegnatario resta). Falsi positivi e
			// rischi accettati restano, per quando ricompare.
			if tr := statoEffettivo(f.TriageState, f.TriageExpiresAt, r.now); tr == model.TriageAcknowledged || tr == model.TriageFixedPending {
				verified = append(verified, f.ID)
				r.triageEvents = append(r.triageEvents, eventoSistema(f, model.TriageNone, model.TriageCauseResolved, r.runID, r.now))
			}
			rr := *f
			rr.Status, rr.ResolvedAt = model.FindingResolved, &r.now
			r.trans = append(r.trans, Transizione{Tipo: model.FindingEventResolved, Finding: rr})
		}
	}
	for start := 0; start < len(gone); start += chunk {
		ids := gone[start:min(start+chunk, len(gone))]
		if err := r.tx.Model(&model.Finding{}).Where("id IN ?", ids).
			Updates(map[string]any{"status": model.FindingResolved, "resolved_at": r.now}).Error; err != nil {
			return err
		}
	}
	for start := 0; start < len(verified); start += chunk {
		ids := verified[start:min(start+chunk, len(verified))]
		if err := r.tx.Model(&model.Finding{}).Where("id IN ?", ids).Updates(resetTriage(r.now)).Error; err != nil {
			return err
		}
	}
	r.stats.Resolved = len(gone)
	return nil
}

// inserisciEventi scrive gli eventi dello storico e di triage accumulati.
func (r *registrazione) inserisciEventi() error {
	if len(r.events) > 0 {
		if err := r.tx.CreateInBatches(&r.events, chunk).Error; err != nil {
			return err
		}
	}
	if len(r.triageEvents) > 0 {
		if err := r.tx.CreateInBatches(&r.triageEvents, chunk).Error; err != nil {
			return err
		}
	}
	return nil
}
