package evidencepack

import (
	"sort"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"

	"gorm.io/gorm"
)

// Limiti delle letture dell'archivio.
const (
	// maxInventario è il tetto degli host dell'inventario letti.
	maxInventario = 20000
	// maxRunLetti è il tetto dei run letti per il periodo: un workflow ogni
	// minuto per un trimestre ne fa 130 mila.
	maxRunLetti = 300000
	lottoRun    = 2000
)

// ArchivioDB legge run e inventario dal database. Le query non usano
// funzioni sulle date né tipi propri di un dialetto: valgono uguale su
// SQLite, MySQL e Postgres.
type ArchivioDB struct {
	db *gorm.DB
}

// NuovoArchivio crea l'archivio sul database.
func NuovoArchivio(db *gorm.DB) *ArchivioDB { return &ArchivioDB{db: db} }

// Run riassume per workflow i run iniziati nel periodo; workflowIDs vuoto
// non filtra. I workflow eliminati compaiono con il solo ID.
//
// I run si leggono a ritroso per ID, a lotti, e il periodo si confronta qui:
// created_at lo scrive GORM con l'ora locale del processo, e su SQLite un
// confronto in SQL fra date con fusi diversi è un confronto fra stringhe.
func (a *ArchivioDB) Run(da, fino time.Time, workflowIDs []uint, acc *accesso.Accesso) ([]RigaRun, error) {
	per := map[uint]*RigaRun{}
	var cursore uint
	letti := 0
	for letti < maxRunLetti {
		q := a.db.Model(&model.WorkflowRun{}).Select("id, workflow_id, status, created_at")
		if len(workflowIDs) > 0 {
			q = q.Where("workflow_id IN ?", workflowIDs)
		}
		if acc != nil && !acc.Tutto {
			q = q.Where("workflow_id IN (?)", a.db.Model(&model.Workflow{}).Select("id").Where("team IN ?", acc.Visibili()))
		}
		if cursore > 0 {
			q = q.Where("id < ?", cursore)
		}
		var lotto []model.WorkflowRun
		if err := q.Order("id desc").Limit(lottoRun).Find(&lotto).Error; err != nil {
			return nil, err
		}
		if len(lotto) == 0 {
			break
		}
		// Gli ID crescono con la data: un lotto tutto più vecchio del periodo
		// chiude la lettura. Un run fuori ordine (un ripristino) si salta.
		recenti := 0
		for _, r := range lotto {
			letti++
			cursore = r.ID
			t := r.CreatedAt.UTC()
			if t.Before(da) || t.After(fino) {
				continue
			}
			recenti++
			x := per[r.WorkflowID]
			if x == nil {
				x = &RigaRun{WorkflowID: r.WorkflowID}
				per[r.WorkflowID] = x
			}
			x.Totali++
			switch r.Status {
			case model.RunSuccess:
				x.Riusciti++
			case model.RunFailed:
				x.Falliti++
			}
			if t.After(x.Ultimo) {
				x.Ultimo = t
			}
		}
		if recenti == 0 || len(lotto) < lottoRun {
			break
		}
	}
	ids := make([]uint, 0, len(per))
	for id := range per {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		var ws []model.Workflow
		if err := a.db.Select("id, name").Where("id IN ?", ids).Find(&ws).Error; err != nil {
			return nil, err
		}
		for _, w := range ws {
			per[w.ID].Workflow = w.Name
		}
	}
	out := make([]RigaRun, 0, len(per))
	for _, r := range per {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].WorkflowID < out[j].WorkflowID })
	return out, nil
}

// Inventario ritorna gli host dichiarati nella pagina Asset (metadati
// dell'host), con il tag se indicato, in ordine.
func (a *ArchivioDB) Inventario(tag string, acc *accesso.Accesso) ([]string, error) {
	q := a.db.Model(&model.AssetMeta{})
	if acc != nil && !acc.Tutto {
		q = q.Where("team IN ?", acc.Visibili())
	}
	if tag != "" {
		// Lo stesso filtro dei finding (tag racchiusi da virgole).
		q = q.Where("tags LIKE ? ESCAPE '!'", findings.TagPattern(tag))
	}
	var hosts []string
	if err := q.Order("host").Limit(maxInventario).Pluck("host", &hosts).Error; err != nil {
		return nil, err
	}
	return hosts, nil
}
