package migrations

import (
	"fmt"

	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// conoscenza0004 crea la tabella della dimensione vettoriale del layer di
// conoscenza (docs/DESIGN-AUDIT-PRODOTTO.md §9.2): model.VettoreDoc, i
// documenti con il loro embedding su cui l'adapter locale calcola la similarità
// coseno. È una tabella nuova, senza chiavi esterne (team e ingaggio_id sono
// partizioni logiche, come per gli altri oggetti partizionati per team).
//
// Il vettoriale è un plus OFF finché non è configurato un endpoint di
// embeddings: la tabella può restare vuota a lungo senza alcun effetto sul
// resto (FAIL-OPEN sul semantico).
//
// Idempotente/guardata: AutoMigrate crea la tabella se manca e aggiunge solo le
// colonne/indici mancanti; su un DB che la aveva già è un no-op veloce. La
// baseline 0001 è congelata e NON referenzia model.VettoreDoc, quindi su un DB
// nuovo è questa migrazione a crearla. Forward-only (Giu nil): una tabella in
// più vuota non fa danno; per tornare indietro si ripristina un backup.
var conoscenza0004 = Migrazione{
	ID: "0004_conoscenza",
	Su: func(tx *gorm.DB) error {
		if err := tx.AutoMigrate(&model.VettoreDoc{}); err != nil {
			return fmt.Errorf("AutoMigrate VettoreDoc: %w", err)
		}
		return nil
	},
	Giu: nil,
}
