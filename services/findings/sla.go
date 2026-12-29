package findings

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// KindSLA è il kind dei finding del nodo sla-breaches@builtin: un finding
// aperto oltre la sua scadenza. Non ha a sua volta una scadenza, altrimenti
// un ritardo genererebbe un ritardo sul ritardo e la dashboard conterebbe due
// volte lo stesso problema.
const KindSLA = "sla-breach"

// MaxGiorniSLA è il tetto dei giorni di una scadenza: dieci anni.
const MaxGiorniSLA = 3650

// SLA è la politica di scadenza dei finding aperti: per ogni gravità, entro
// quanti giorni dalla prima osservazione (first_seen) il finding va corretto.
// 0 vuol dire nessuna scadenza.
type SLA struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// DefaultSLA è la politica quando l'amministratore non ne ha salvata una:
// 7 giorni per critical, 30 per high, 90 per medium, 180 per low, nessuna
// scadenza per info.
func DefaultSLA() SLA {
	return SLA{Critical: 7, High: 30, Medium: 90, Low: 180, Info: 0}
}

// Valida controlla che i giorni siano fra 0 e MaxGiorniSLA.
func (p SLA) Valida() error {
	for _, sev := range Severities {
		if g := p.Giorni(string(sev)); g < 0 || g > MaxGiorniSLA {
			return fmt.Errorf("%s: %d giorni fuori scala (0-%d, 0 = nessuna scadenza)", sev, g, MaxGiorniSLA)
		}
	}
	return nil
}

// Giorni ritorna i giorni concessi a una gravità (0 = nessuna scadenza).
func (p SLA) Giorni(sev string) int {
	switch plugincontract.Severity(strings.ToLower(sev)) {
	case plugincontract.SeverityCritical:
		return p.Critical
	case plugincontract.SeverityHigh:
		return p.High
	case plugincontract.SeverityMedium:
		return p.Medium
	case plugincontract.SeverityLow:
		return p.Low
	case plugincontract.SeverityInfo:
		return p.Info
	}
	return 0
}

// Scadenza ritorna quando il finding va corretto: first_seen più i giorni
// della sua gravità. nil se la gravità non ha scadenza o il kind è KindSLA.
func (p SLA) Scadenza(kind, sev string, firstSeen time.Time) *time.Time {
	g := p.Giorni(sev)
	if g <= 0 || kind == KindSLA || firstSeen.IsZero() {
		return nil
	}
	t := firstSeen.UTC().AddDate(0, 0, g)
	return &t
}

// SetSLA collega la politica di scadenza: fn viene chiamata a ogni lettura,
// così una modifica dalla console vale subito. nil = DefaultSLA.
func (s *Store) SetSLA(fn func() SLA) { s.sla = fn }

// PoliticaSLA ritorna la politica in uso.
func (s *Store) PoliticaSLA() SLA {
	if s.sla == nil {
		return DefaultSLA()
	}
	return s.sla()
}

// conScadenza aggiunge a un finding i campi calcolati due_at e overdue, e
// porta il triage allo stato effettivo (conTriage). overdue vale solo per i
// finding aperti e attivi: un rischio accettato o un falso positivo
// conservano la scadenza ma non sono in ritardo.
func conScadenza(d dto.FindingDTO, p SLA, ora time.Time) dto.FindingDTO {
	d = conTriage(d, ora)
	d.DueAt = p.Scadenza(d.Kind, d.Severity, d.FirstSeen)
	d.Overdue = d.DueAt != nil && d.Status == model.FindingOpen && !ora.Before(*d.DueAt) && !d.TriageState.Suppressed()
	return d
}

// inRitardo restringe la query ai finding aperti e attivi (né rischi
// accettati né falsi positivi, vedi condAttivo) oltre la scadenza. È una
// OR di condizioni per gravità con soglie calcolate qui, senza funzioni sulle
// date: vale uguale su SQLite, MySQL e Postgres. AddDate e il confronto
// "first_seen <= ora - giorni" equivalgono a "ora >= first_seen + giorni".
func inRitardo(q *gorm.DB, p SLA, ora time.Time) *gorm.DB {
	var parti []string
	var args []any
	for _, sev := range Severities {
		g := p.Giorni(string(sev))
		if g <= 0 {
			continue
		}
		parti = append(parti, "(severity_rank = ? AND first_seen <= ?)")
		args = append(args, sev.Rank(), ora.UTC().AddDate(0, 0, -g))
	}
	if len(parti) == 0 {
		return q.Where("1 = 0")
	}
	attivo, attivoArgs := condAttivo(ora)
	return q.Where("status = ? AND kind <> ?", model.FindingOpen, KindSLA).Where(attivo, attivoArgs...).
		Where("("+strings.Join(parti, " OR ")+")", args...)
}

// CountOverdue conta i finding aperti oltre la scadenza.
func (s *Store) CountOverdue() (int64, error) {
	var n int64
	err := inRitardo(s.db.Model(&model.Finding{}), s.PoliticaSLA(), s.now()).Count(&n).Error
	return n, err
}

// MaxScaduti è il tetto ai finding in ritardo letti dal nodo sla-breaches.
const MaxScaduti = 5000

// Scaduti ritorna i finding aperti oltre la scadenza che rispettano f, senza
// i rischi accettati e i falsi positivi (inRitardo)
// (Status e Overdue vengono forzati), dal più grave, al massimo limite, con
// i metadati del loro host. Il booleano dice se ce n'erano altri oltre
// limite.
func (s *Store) Scaduti(f Filter, limite int) ([]dto.FindingDTO, bool, error) {
	limite = min(max(limite, 1), MaxScaduti)
	f.Status, f.Overdue = model.FindingOpen, true
	p, ora := s.PoliticaSLA(), s.now()
	var rows []model.Finding
	if err := s.filtratoCon(f, p, ora).Order(listOrder).Limit(limite + 1).Find(&rows).Error; err != nil {
		return nil, false, err
	}
	altri := len(rows) > limite
	if altri {
		rows = rows[:limite]
	}
	out := make([]dto.FindingDTO, 0, len(rows))
	for i := range rows {
		out = append(out, conScadenza(ToDTO(&rows[i]), p, ora))
	}
	// Proprietario, tag e criticità dell'host: il nodo li mette sui ritardi,
	// per instradarli a valle.
	if err := s.withMeta(out, f.Accesso); err != nil {
		return nil, false, err
	}
	return out, altri, nil
}
