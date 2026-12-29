package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

// Esporta scrive il backup del database in w, compresso con gzip.
//
// Su MySQL e Postgres legge tutto in una transazione in sola lettura con
// isolamento REPEATABLE READ, quindi da una fotografia coerente anche col
// server che lavora. Su SQLite una transazione lunga bloccherebbe le
// scritture del server (con il journal di default): legge senza, tabella per
// tabella, e un run che finisce durante l'export può comparire a metà.
func Esporta(ctx context.Context, db *gorm.DB, w io.Writer, op Opzioni) (Riepilogo, error) {
	zw := gzip.NewWriter(w)
	rie, err := esporta(ctx, db, zw, op)
	if cerr := zw.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("chiusura dello stream gzip: %w", cerr)
	}
	return rie, err
}

func esporta(ctx context.Context, db *gorm.DB, w io.Writer, op Opzioni) (Riepilogo, error) {
	db = db.WithContext(ctx)
	dialetto := db.Dialector.Name()
	schemi := make([]*schema.Schema, 0, len(tabelle))
	rie := Riepilogo{Righe: map[string]int64{}}
	for _, t := range tabelle {
		if !op.include(t) {
			continue
		}
		s, err := schemaDi(db, t.modello)
		if err != nil {
			return rie, err
		}
		if !db.Migrator().HasTable(s.Table) {
			// HasTable risponde false anche quando la query non parte.
			if err := ctx.Err(); err != nil {
				return rie, err
			}
			return rie, fmt.Errorf("il database non ha la tabella %s: non è un database di checkmate, "+
				"o il server non l'ha ancora inizializzato (va avviato una volta)", s.Table)
		}
		schemi = append(schemi, s)
		rie.Tabelle = append(rie.Tabelle, s.Table)
	}

	bw := bufio.NewWriterSize(w, 64<<10)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	err := enc.Encode(Intestazione{
		Formato: Formato, Versione: Versione, CreatoIl: time.Now().UTC(),
		Dialetto: dialetto, Run: op.Run, Audit: op.Audit, Tabelle: rie.Tabelle,
	})
	if err != nil {
		return rie, err
	}

	leggi := func(tx *gorm.DB) error {
		for _, s := range schemi {
			n, err := esportaTabella(ctx, tx, s, enc)
			rie.Righe[s.Table] = n
			if err != nil {
				return fmt.Errorf("export della tabella %s: %w", s.Table, err)
			}
		}
		return nil
	}
	if dialetto == "sqlite" {
		err = leggi(db)
	} else {
		err = db.Transaction(leggi, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	}
	if err != nil {
		return rie, err
	}
	if err := enc.Encode(voceScritta{Fine: true, Righe: rie.Righe}); err != nil {
		return rie, err
	}
	return rie, bw.Flush()
}

// esportaTabella scrive tutte le righe di una tabella, anche quelle
// cancellate in modo logico (DeletedAt): il backup è il database com'è.
// Legge a pagine sulla chiave primaria, che non rallentano come un OFFSET.
func esportaTabella(ctx context.Context, db *gorm.DB, s *schema.Schema, enc *json.Encoder) (int64, error) {
	pk := s.PrioritizedPrimaryField
	if pk == nil {
		return 0, fmt.Errorf("la tabella non ha una chiave primaria")
	}
	var n int64
	var ultimo any
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		righe := reflect.New(reflect.SliceOf(s.ModelType))
		q := db.Unscoped().Table(s.Table).
			Order(clause.OrderByColumn{Column: clause.Column{Name: pk.DBName}}).Limit(lotto)
		if ultimo != nil {
			q = q.Where(clause.Gt{Column: clause.Column{Name: pk.DBName}, Value: ultimo})
		}
		if err := q.Find(righe.Interface()).Error; err != nil {
			return n, err
		}
		elenco := righe.Elem()
		for i := 0; i < elenco.Len(); i++ {
			el := elenco.Index(i)
			riga := make(map[string]any, len(s.DBNames))
			for _, nome := range s.DBNames {
				v, _ := s.FieldsByDBName[nome].ValueOf(ctx, el)
				riga[nome] = v
			}
			if err := enc.Encode(voceScritta{Tabella: s.Table, Riga: riga}); err != nil {
				return n, err
			}
			ultimo, _ = pk.ValueOf(ctx, el)
			n++
		}
		if elenco.Len() < lotto {
			return n, nil
		}
	}
}
