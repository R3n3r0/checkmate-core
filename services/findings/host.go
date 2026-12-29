package findings

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"

	"gorm.io/gorm"
)

// L'host di un finding è la macchina a cui l'asset appartiene: 127.0.0.1,
// http://127.0.0.1:18765 e http://127.0.0.1:18765/ sono tre asset (e tre
// identità diverse, che non si toccano) ma un solo host. Serve solo a
// raggruppare: non entra nel fingerprint.

// NoHost è il valore del filtro host che seleziona i finding senza host
// (asset come "workflow" o un identificativo di CVE). HostOf non ritorna mai
// "-": un'etichetta DNS non può iniziare con un trattino.
const NoHost = "-"

// HostOf ricava l'host dall'asset di un finding: è plugincontract.HostOf,
// che sta nel contratto perché anche i plugin devono poter calcolare l'host
// con cui l'host indicizza i metadati degli asset (Input.AssetMeta). Vedi
// lì le regole.
func HostOf(asset string) string { return plugincontract.HostOf(asset) }

// backfillBatch è quante righe legge per volta BackfillHosts.
const backfillBatch = 1000

// BackfillHosts calcola l'host dei finding salvati prima che la colonna
// esistesse. È idempotente e gira a ogni avvio: tocca solo le righe con host
// vuoto, a blocchi ordinati per id, e lascia vuote quelle il cui asset non è
// un host. Ritorna quante righe ha aggiornato. Il calcolo è in Go (HostOf),
// non in SQL: così vale uguale su SQLite, MySQL e Postgres.
func BackfillHosts(db *gorm.DB) (int, error) {
	updated := 0
	var last uint
	for {
		var rows []struct {
			ID    uint
			Asset string
		}
		if err := db.Model(&model.Finding{}).Select("id, asset").
			Where("host = ? AND id > ?", "", last).Order("id asc").Limit(backfillBatch).
			Scan(&rows).Error; err != nil {
			return updated, err
		}
		if len(rows) == 0 {
			return updated, nil
		}
		last = rows[len(rows)-1].ID
		byHost := map[string][]uint{}
		for _, r := range rows {
			if h := truncate(HostOf(r.Asset), maxAsset); h != "" {
				byHost[h] = append(byHost[h], r.ID)
			}
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			for h, ids := range byHost {
				for start := 0; start < len(ids); start += chunk {
					part := ids[start:min(start+chunk, len(ids))]
					res := tx.Model(&model.Finding{}).Where("id IN ? AND host = ?", part, "").Update("host", h)
					if res.Error != nil {
						return res.Error
					}
					updated += int(res.RowsAffected)
				}
			}
			return nil
		})
		if err != nil {
			return updated, err
		}
		if len(rows) < backfillBatch {
			return updated, nil
		}
	}
}
