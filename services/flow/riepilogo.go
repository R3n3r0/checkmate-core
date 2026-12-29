package flow

// Riepilogo e confronto dei run.
//
// Un run produce molte uscite, una per porta di ogni nodo. Quelle che
// contano per tutti l'host le raccoglie già da sé (finding, asset, relazioni,
// stato); il riepilogo (dto.RunDigest) le mette insieme per il run: quanti
// finding hanno trovato i nodi e di che gravità, cosa il run ha cambiato
// nello storico (nuovi, risolti, cambiati, riaperti), come sono andati i
// nodi, quali host ha toccato. Si calcola a fine run e si salva nel run,
// così resta anche quando la pulizia toglie l'output dei nodi.
//
// Il confronto mette due run uno contro l'altro: i finding che uno ha e
// l'altro no, quelli cambiati, e i nodi affiancati. Lavora sull'output dei
// nodi, quindi solo finché c'è.

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

// Tetti del riepilogo e del confronto.
const (
	MaxHostRiepilogo   = 20
	MaxFindingRisposta = 1000
)

// ErrOutputPotato: l'output dei nodi del run non c'è più.
var ErrOutputPotato = errors.New("l'output dei nodi di questo run è stato tolto dalla pulizia dei run vecchi: restano solo il riepilogo e gli esiti")

// ConfrontoError è un confronto che non si può fare (400/409).
type ConfrontoError struct{ Motivo string }

func (e *ConfrontoError) Error() string { return e.Motivo }

// trovatiNelRun raccoglie i finding dagli output salvati dei nodi, come li
// raccoglie l'ingest (deduplica compresa), con il nodo che li ha prodotti.
func trovatiNelRun(nodi []model.NodeRun) []dto.RunFinding {
	uscite := make([]findings.NodeOutput, 0, len(nodi))
	for _, nr := range nodi {
		if nr.Output == "" {
			continue
		}
		var o plugincontract.Output
		if json.Unmarshal([]byte(nr.Output), &o) != nil {
			continue
		}
		uscite = append(uscite, findings.NodeOutput{NodeID: nr.NodeID, Ran: true, Output: o})
	}
	c := findings.CollectNodes(uscite)
	out := make([]dto.RunFinding, 0, len(c.Findings))
	for i, f := range c.Findings {
		sev := string(f.Severity)
		if sev == "" {
			sev = string(plugincontract.SeverityInfo)
		}
		out = append(out, dto.RunFinding{Fingerprint: f.Fingerprint(), Severity: sev, Title: f.Title,
			Asset: f.Asset, Kind: f.Kind, NodeID: c.Nodes[i]})
	}
	ordinaTrovati(out)
	return out
}

// ordinaTrovati: dal più grave, poi per asset e titolo.
func ordinaTrovati(fs []dto.RunFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := plugincontract.Severity(fs[i].Severity).Rank(), plugincontract.Severity(fs[j].Severity).Rank()
		if ri != rj {
			return ri > rj
		}
		if fs[i].Asset != fs[j].Asset {
			return fs[i].Asset < fs[j].Asset
		}
		return fs[i].Title < fs[j].Title
	})
}

// calcolaRiepilogo mette insieme il riepilogo di un run dai suoi NodeRun
// (basta l'esito, non l'output), dai finding trovati dai nodi e dagli eventi
// dei finding che il run ha registrato.
func (s *Service) calcolaRiepilogo(run *model.WorkflowRun, nodi []model.NodeRun, trovati []dto.RunFinding, scoperti int) dto.RunDigest {
	d := dto.RunDigest{BySeverity: map[string]int{}, Events: map[string]int{}, Nodes: map[string]int{}, Hosts: []string{},
		AssetsDiscovered: scoperti}
	for _, sev := range findings.Severities {
		d.BySeverity[string(sev)] = 0
	}
	for _, nr := range nodi {
		d.Nodes[string(nr.Status)]++
		if nr.Reused {
			d.Reused++
		}
	}
	d.Findings = len(trovati)
	perHost := map[string]int{}
	for _, f := range trovati {
		d.BySeverity[f.Severity]++
		if h := plugincontract.HostOf(f.Asset); h != "" {
			perHost[h]++
		}
	}
	d.HostCount = len(perHost)
	for h := range perHost {
		d.Hosts = append(d.Hosts, h)
	}
	sort.Slice(d.Hosts, func(i, j int) bool {
		if perHost[d.Hosts[i]] != perHost[d.Hosts[j]] {
			return perHost[d.Hosts[i]] > perHost[d.Hosts[j]]
		}
		return d.Hosts[i] < d.Hosts[j]
	})
	if len(d.Hosts) > MaxHostRiepilogo {
		d.Hosts = d.Hosts[:MaxHostRiepilogo]
	}
	var eventi []struct {
		Type model.FindingEventType
		N    int
	}
	if err := s.db.Model(&model.FindingEvent{}).Select("type, COUNT(*) AS n").Where("run_id = ?", run.ID).
		Group("type").Scan(&eventi).Error; err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: eventi per il riepilogo", run.ID))
	}
	for _, t := range []model.FindingEventType{model.FindingEventNew, model.FindingEventResolved,
		model.FindingEventChanged, model.FindingEventReopened} {
		d.Events[string(t)] = 0
	}
	for _, e := range eventi {
		d.Events[string(e.Type)] = e.N
	}
	if fine := fineRun(run); fine != nil {
		d.DurationMs = fine.Sub(run.CreatedAt).Milliseconds()
	}
	return d
}

// salvaRiepilogo calcola e salva il riepilogo di un run concluso. Un
// errore resta nel log: il run è già salvato.
//
// soloSeManca è per i lavori in background (pulizia, riepiloghi arretrati):
// non tocca un run che ha già il riepilogo o non ha più l'output, e scrive
// solo se nel frattempo nessuno l'ha fatto. Con più istanze, un'altra può
// aver già calcolato il riepilogo e potato il run: riscriverlo dall'output
// vuoto lo azzererebbe per sempre.
func (s *Service) salvaRiepilogo(runID uint, scoperti int, soloSeManca bool) {
	run, err := s.runConNodi(runID)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: lettura per il riepilogo", runID))
		return
	}
	if soloSeManca && (run.Summary != "" || run.OutputPruned) {
		return
	}
	trovati, err := s.trovatiDelRun(run)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: finding per il riepilogo", runID))
		return
	}
	d := s.calcolaRiepilogo(run, run.NodeRuns, trovati, scoperti)
	b, err := json.Marshal(d)
	if err == nil {
		q := s.db.Model(&model.WorkflowRun{}).Where("id = ?", runID)
		if soloSeManca {
			q = q.Where("(summary IS NULL OR summary = '') AND output_pruned = ?", false)
		}
		err = q.UpdateColumn("summary", string(b)).Error
	}
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("run %d: salvataggio del riepilogo", runID))
	}
}

// riepilogoSalvato legge il riepilogo salvato nel run; nil se non c'è.
func riepilogoSalvato(run *model.WorkflowRun) *dto.RunDigest {
	if run.Summary == "" {
		return nil
	}
	var d dto.RunDigest
	if json.Unmarshal([]byte(run.Summary), &d) != nil {
		return nil
	}
	return &d
}
