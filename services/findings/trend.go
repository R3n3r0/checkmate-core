package findings

import (
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Limiti dell'andamento.
const (
	DefaultTrendDays = 30
	MaxTrendDays     = 365
)

// TrendApprossimazione è la nota che accompagna l'andamento: lo storico non
// salva lo stato dei finding giorno per giorno, il passato si ricostruisce.
const TrendApprossimazione = "Aperti alla fine di ogni giorno (UTC; oggi: adesso), ricostruiti da first_seen e resolved_at: " +
	"un finding conta come aperto da quando è stato visto la prima volta fino alla sua risoluzione. " +
	"Un finding risolto e poi riaperto risulta aperto anche nel periodo in cui era risolto, " +
	"e conta con la gravità attuale anche nei giorni in cui ne aveva un'altra."

// Trend conta, per ogni giorno da giorni fa a oggi (giorni+1 punti), i
// finding che rispettano f aperti alla fine del giorno, per gravità. Status,
// Overdue, RisoltiDal e la paginazione di f sono ignorati: lo stato si
// ricostruisce dalle date (TrendApprossimazione). giorni è limitato a
// 1..MaxTrendDays.
func (s *Store) Trend(f Filter, giorni int) (*dto.FindingTrend, error) {
	giorni = min(max(giorni, 1), MaxTrendDays)
	ora := s.now().UTC()
	oggi := time.Date(ora.Year(), ora.Month(), ora.Day(), 0, 0, 0, 0, time.UTC)
	base := oggi.AddDate(0, 0, -giorni)
	const giorno = 24 * time.Hour

	// diff[sev][i] è la differenza di aperti fra il giorno i e il precedente:
	// ogni finding apre un intervallo di giorni, una somma cumulata li conta.
	diff := make(map[string][]int64, len(Severities))
	for _, sev := range Severities {
		diff[string(sev)] = make([]int64, giorni+2)
	}

	f.Status, f.Overdue, f.RisoltiDal = "", false, nil
	q := s.filtratoCon(f, SLA{}, ora).
		Select("id, severity_rank, status, first_seen, resolved_at").
		Where("first_seen <= ?", ora).
		Where("(resolved_at IS NULL OR resolved_at > ?)", base)
	var righe []model.Finding
	err := q.FindInBatches(&righe, 2000, func(_ *gorm.DB, _ int) error {
		for _, r := range righe {
			primo, ultimo, ok := intervalloAperto(r, base, ora, giorni, giorno)
			if !ok {
				continue
			}
			d := diff[severityOfRank(r.SeverityRank)]
			d[primo]++
			d[ultimo+1]--
		}
		return nil
	}).Error
	if err != nil {
		return nil, err
	}

	out := &dto.FindingTrend{Days: giorni, GeneratedAt: ora, Points: make([]dto.TrendPoint, 0, giorni+1), Approximation: TrendApprossimazione}
	correnti := make(map[string]int64, len(Severities))
	for i := 0; i <= giorni; i++ {
		p := dto.TrendPoint{Date: base.AddDate(0, 0, i).Format("2006-01-02"), BySeverity: make(map[string]int64, len(Severities))}
		for _, sev := range Severities {
			k := string(sev)
			correnti[k] += diff[k][i]
			p.BySeverity[k] = correnti[k]
			p.Total += correnti[k]
		}
		out.Points = append(out.Points, p)
	}
	return out, nil
}

// intervalloAperto dà il primo e l'ultimo indice di giorno in cui il finding
// risulta aperto alla fine del giorno. La fine del giorno i è base+(i+1)
// giorni, tranne l'ultimo (i = giorni), che finisce adesso. Aperto
// all'istante t vuol dire first_seen <= t e (mai risolto o resolved_at > t).
func intervalloAperto(r model.Finding, base, ora time.Time, giorni int, giorno time.Duration) (int, int, bool) {
	if r.FirstSeen.After(ora) {
		return 0, 0, false
	}
	primo := 0
	if d := r.FirstSeen.Sub(base); d > 0 {
		primo = int((d+giorno-1)/giorno) - 1
	}
	ultimo := giorni
	switch {
	case r.ResolvedAt != nil && !r.ResolvedAt.After(ora):
		d := r.ResolvedAt.Sub(base)
		if d <= 0 {
			return 0, 0, false
		}
		ultimo = min(int((d+giorno-1)/giorno)-2, giorni-1)
	case r.ResolvedAt == nil && r.Status == model.FindingResolved:
		// Risolto senza data: non si sa da quando, meglio non contarlo.
		return 0, 0, false
	}
	if primo > ultimo {
		return 0, 0, false
	}
	return primo, ultimo, true
}

// Conta i finding che rispettano f.
func (s *Store) Conta(f Filter) (int64, error) {
	var n int64
	err := s.filtered(f).Count(&n).Error
	return n, err
}

// ContaEventi conta gli eventi del tipo dato fra da (compreso) e a (escluso)
// sui finding che rispettano f, a prescindere dal loro stato attuale.
func (s *Store) ContaEventi(f Filter, tipo model.FindingEventType, da, a time.Time) (int64, error) {
	f.Status, f.Overdue, f.RisoltiDal = "", false, nil
	var n int64
	err := s.db.Model(&model.FindingEvent{}).
		Where("type = ? AND created_at >= ? AND created_at < ? AND finding_id IN (?)", tipo, da.UTC(), a.UTC(), s.filtered(f).Select("id")).
		Count(&n).Error
	return n, err
}
