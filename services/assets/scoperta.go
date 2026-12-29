package assets

import (
	"fmt"
	"sort"
	"time"

	"go-va-continous-scanner/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Applica salva in una transazione i metadati già validati (Validate) di
// più host: crea quelli con ID 0, aggiorna owner, tag e criticità degli
// altri (le note restano come sono). È la scrittura del nodo
// asset-meta-sync@builtin: tutto o niente, così un errore a metà non lascia
// una sincronizzazione parziale. actor finisce in UpdatedBy.
//
// conferma è l'opzione confirm del nodo: la sorgente è un inventario
// (una CMDB) e i suoi host sono confermati, anche gli scoperti. Senza, gli
// host nuovi entrano scoperti e lo stato degli altri non cambia: un nodo
// che arricchisce i metadati non decide da solo cosa scansionare.
func (s *Store) Applica(righe []model.AssetMeta, actor string, conferma bool) error {
	actor = clip(actor, 300)
	return s.db.Transaction(func(tx *gorm.DB) error {
		for i := range righe {
			m := righe[i]
			m.UpdatedBy = actor
			if m.ID == 0 {
				taken, err := hostTaken(tx, m.Host, 0)
				if err != nil {
					return err
				}
				if taken {
					return fmt.Errorf("%w: %s", ErrDuplicate, m.Host)
				}
				m.Status = model.AssetDiscovered
				if conferma {
					m.Status = model.AssetConfirmed
				}
				if err := tx.Create(&m).Error; err != nil {
					return err
				}
				continue
			}
			// Mappa e non struct: i valori vuoti (tag tolti, criticità
			// azzerata) vanno scritti.
			campi := map[string]any{
				"owner": m.Owner, "tags": m.Tags, "criticality": m.Criticality,
				"criticality_rank": m.CriticalityRank, "updated_by": m.UpdatedBy,
			}
			if conferma {
				// Uno scoperto che il CMDB conosce è confermato; un
				// escluso resta escluso, è la decisione di una persona.
				campi["status"] = gorm.Expr("CASE WHEN status = ? THEN ? ELSE status END", model.AssetDiscovered, model.AssetConfirmed)
			}
			res := tx.Model(&model.AssetMeta{}).Where("id = ? AND host = ?", m.ID, m.Host).Updates(campi)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return fmt.Errorf("%w: %s", ErrNotFound, m.Host)
			}
		}
		return nil
	})
}

// MaxScopertiPerRun è quanti host al massimo un run aggiunge o aggiorna fra
// gli asset: un plugin che emette centomila nomi non riempie l'inventario.
const MaxScopertiPerRun = 1000

// MaxScoperti è quanti asset da confermare possono esserci in tutto: oltre,
// i run aggiornano gli avvistamenti ma non aggiungono host. Una sorgente
// che emette nomi a caso non riempie il database; chi conferma o esclude
// fa posto.
const MaxScoperti = 10000

// AttoreScoperta è l'UpdatedBy degli asset creati da un run.
const AttoreScoperta = "checkmate (scoperta)"

// Osservati registra gli host visti da un run, con chi li ha trovati
// (fonte, per host): quelli nuovi diventano asset discovered, da
// confermare; per quelli che ci sono già, confermati, scoperti o esclusi,
// si aggiorna solo l'ultimo avvistamento. Gli host oltre
// MaxScopertiPerRun restano fuori, e i nuovi oltre MaxScoperti in tutto.
// Ritorna quanti asset ha creato.
func (s *Store) Osservati(fonte map[string]string, ora time.Time) (int, error) {
	return s.OsservatiIn(fonte, ora, "")
}

// OsservatiIn è Osservati per un run di un workflow del team dato: gli
// asset nuovi sono di quel team ("" = comuni).
func (s *Store) OsservatiIn(fonte map[string]string, ora time.Time, team string) (int, error) {
	host := make([]string, 0, len(fonte))
	for h := range fonte {
		if h != "" && len(h) <= MaxHostLength {
			host = append(host, h)
		}
	}
	sort.Strings(host)
	if len(host) > MaxScopertiPerRun {
		host = host[:MaxScopertiPerRun]
	}
	nuovi := 0
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var scoperti int64
		if err := tx.Model(&model.AssetMeta{}).Where("status = ?", model.AssetDiscovered).Count(&scoperti).Error; err != nil {
			return err
		}
		posto := MaxScoperti - int(scoperti)
		for start := 0; start < len(host); start += chunk {
			parte := host[start:min(start+chunk, len(host))]
			var visti []model.AssetMeta
			if err := tx.Select("id", "host", "first_seen").Where("host IN ?", parte).Find(&visti).Error; err != nil {
				return err
			}
			gia := make(map[string]bool, len(visti))
			var senzaPrimo []uint
			for _, v := range visti {
				gia[v.Host] = true
				if v.FirstSeen == nil {
					senzaPrimo = append(senzaPrimo, v.ID)
				}
			}
			if len(visti) > 0 {
				ids := make([]uint, 0, len(visti))
				for _, v := range visti {
					ids = append(ids, v.ID)
				}
				// UpdateColumn: l'ultimo avvistamento non è una modifica
				// di una persona, updated_at resta com'è.
				if err := tx.Model(&model.AssetMeta{}).Where("id IN ?", ids).UpdateColumn("last_seen", ora).Error; err != nil {
					return err
				}
				if len(senzaPrimo) > 0 {
					if err := tx.Model(&model.AssetMeta{}).Where("id IN ?", senzaPrimo).UpdateColumn("first_seen", ora).Error; err != nil {
						return err
					}
				}
			}
			var righe []model.AssetMeta
			for _, h := range parte {
				if gia[h] {
					continue
				}
				primo, ultimo := ora, ora
				righe = append(righe, model.AssetMeta{
					Host: h, Team: team, Status: model.AssetDiscovered, Source: clip(fonte[h], 200),
					FirstSeen: &primo, LastSeen: &ultimo, UpdatedBy: AttoreScoperta,
				})
			}
			if len(righe) > max(posto, 0) {
				righe = righe[:max(posto, 0)]
			}
			if len(righe) == 0 {
				continue
			}
			// Un altro run può aver creato lo stesso host nel frattempo: il
			// suo vale quanto il nostro.
			res := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "host"}}, DoNothing: true}).Create(&righe)
			if res.Error != nil {
				return res.Error
			}
			nuovi += int(res.RowsAffected)
			posto -= int(res.RowsAffected)
		}
		return nil
	})
	return nuovi, err
}
