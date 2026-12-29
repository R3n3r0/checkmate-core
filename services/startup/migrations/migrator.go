// Package migrations è il framework di migrazioni versionate dello schema e
// dei dati, costruito solo su gorm e sulla libreria standard. Una tabella
// schema_migrations (model.SchemaMigration) registra cosa è già stato
// applicato; Esegui applica in ordine le migrazioni pendenti e le registra.
//
// La prima migrazione, 0001_baseline, è la fotografia dello schema al momento
// del passaggio al framework: avvolge l'AutoMigrate di tutti i modelli più le
// migrazioni di dati che prima stavano dentro migrate(). Da qui in poi è
// congelata: ogni cambiamento di schema futuro è una NUOVA migrazione
// (0002...), aggiunta in fondo a Migrazioni, idempotente/guardata — mai un
// ritocco a una migrazione già rilasciata.
package migrations

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// IDBaseline è l'ID della migrazione fotografia dello schema pre-framework.
const IDBaseline = "0001_baseline"

// Migrazione è un passo versionato dello schema o dei dati. Su applica la
// migrazione; Giu la annulla dove è praticabile (opzionale: su SQLite molte
// Giu non lo sono, vedi Rollback). Su e Giu ricevono la connessione già nella
// transazione quando il driver la regge (applica/Rollback se ne occupa).
type Migrazione struct {
	ID  string
	Su  func(tx *gorm.DB) error
	Giu func(tx *gorm.DB) error // opzionale; nil = forward-only
}

// Migrazioni è l'elenco ordinato: è l'ordine di applicazione. Le nuove si
// aggiungono IN FONDO; gli ID non si riusano, non si rinumerano, non si
// inseriscono in mezzo.
var Migrazioni = []Migrazione{
	baseline0001,         // definita in 0001_baseline.go
	promemoriaPolicy0002, // definita in 0002_promemoria_policy.go
	ingaggio0003,         // definita in 0003_ingaggio.go
	conoscenza0004,       // definita in 0004_conoscenza.go
}

// somma è la somma di controllo registrata per una migrazione: l'hash
// dell'ID, stabile. La baseline riflette i modelli vivi (usa AutoMigrate), e
// anche le migrazioni future cambierebbero somma solo se cambiasse l'ID: per
// questo la somma serve a riconoscere una riga scritta con uno schema di
// versioning diverso (futuro), non a cogliere una modifica al corpo di una
// migrazione (che non va mai ritoccata dopo il rilascio).
func somma(m Migrazione) string {
	h := sha256.Sum256([]byte(m.ID))
	return hex.EncodeToString(h[:])
}

// Esegui crea schema_migrations e applica le migrazioni pendenti in ordine.
func Esegui(db *gorm.DB) error {
	if err := db.AutoMigrate(&model.SchemaMigration{}); err != nil {
		return fmt.Errorf("creazione di schema_migrations: %w", err)
	}
	applicate, err := idApplicati(db)
	if err != nil {
		return err
	}
	for _, m := range Migrazioni {
		if atteso, ok := applicate[m.ID]; ok {
			// Già applicata: avvisa se la definizione è cambiata, non bloccare.
			if atteso != "" && atteso != somma(m) {
				logger.LogInfo(fmt.Sprintf("migrazioni: %s ha una somma diversa da quella registrata", m.ID))
			}
			continue
		}
		// La baseline 0001 (e ogni migrazione) si applica SEMPRE quando non è
		// ancora registrata, anche su un DB già inizializzato dal vecchio
		// migrate() inline: il suo Su è idempotente (AutoMigrate aggiunge solo
		// le colonne/tabelle mancanti, le migrazioni di dati sono guardate),
		// quindi su un DB già allineato è un no-op veloce — come faceva il
		// vecchio migrate() a ogni avvio — mentre su un DB di una versione
		// precedente aggiunge le colonne nuove. Nessuna scorciatoia di
		// "adozione" che salterebbe l'AutoMigrate e lascerebbe un upgrade senza
		// le colonne nuove.
		if err := applica(db, m); err != nil {
			return fmt.Errorf("migrazione %s: %w", m.ID, err)
		}
		logger.LogInfo("migrazioni: applicata " + m.ID)
	}
	return nil
}

// idApplicati legge il registro e torna ID → checksum registrato.
func idApplicati(db *gorm.DB) (map[string]string, error) {
	var righe []model.SchemaMigration
	if err := db.Find(&righe).Error; err != nil {
		return nil, fmt.Errorf("lettura di schema_migrations: %w", err)
	}
	out := make(map[string]string, len(righe))
	for _, r := range righe {
		out[r.ID] = r.Checksum
	}
	return out, nil
}

// registra scrive la riga della migrazione nel registro.
func registra(tx *gorm.DB, m Migrazione) error {
	return tx.Create(&model.SchemaMigration{
		ID: m.ID, Checksum: somma(m), AppliedAt: time.Now().UTC(),
	}).Error
}

// applica esegue Su e registra la riga. Su Postgres le due cose vanno nella
// STESSA transazione: la DDL di Postgres è transazionale, così applicazione e
// registro sono atomici (un errore a metà non lascia né schema né riga a
// pezzi). Su SQLite e MySQL la transazione non protegge la DDL — MySQL fa
// commit implicito a ogni DDL, e il table-rebuild che GORM fa per certe
// alterazioni su SQLite può uscire dalla transazione — quindi si esegue Su e
// subito dopo si registra, accettando che un crash tra i due lasci una
// migrazione applicata ma non registrata: è il motivo per cui ogni Su deve
// essere idempotente (riapplicarla non deve rompere nulla).
func applica(db *gorm.DB, m Migrazione) error {
	if db.Dialector.Name() == "postgres" {
		return db.Transaction(func(tx *gorm.DB) error {
			if err := m.Su(tx); err != nil {
				return err
			}
			return registra(tx, m)
		})
	}
	if err := m.Su(db); err != nil {
		return err
	}
	return registra(db, m)
}

// Rollback annulla una migrazione applicata, dove la sua Giu esiste. Molte
// migrazioni sono forward-only (Giu nil): su SQLite togliere una colonna o un
// indice richiede spesso di ricostruire la tabella, e per i dati già
// trasformati non c'è un inverso. In quei casi si torna indietro ripristinando
// un backup (services/backup). Rollback è per gli strumenti da riga di
// comando, non per l'avvio.
func Rollback(db *gorm.DB, id string) error {
	for _, m := range Migrazioni {
		if m.ID != id {
			continue
		}
		if m.Giu == nil {
			return fmt.Errorf("la migrazione %s è forward-only: per annullarla ripristina un backup", id)
		}
		giu := func(tx *gorm.DB) error {
			if err := m.Giu(tx); err != nil {
				return err
			}
			return tx.Delete(&model.SchemaMigration{ID: id}).Error
		}
		if db.Dialector.Name() == "postgres" {
			return db.Transaction(giu)
		}
		return giu(db)
	}
	return fmt.Errorf("migrazione sconosciuta: %s", id)
}
