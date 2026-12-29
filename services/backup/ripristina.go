package backup

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// ErrNonVuoto: il database di destinazione ha già dei dati.
var ErrNonVuoto = errors.New("il database di destinazione non è vuoto")

// OpzioniRipristino regola il ripristino.
type OpzioniRipristino struct {
	// Forza sostituisce i dati di un database non vuoto: le tabelle del
	// backup vengono svuotate prima di scrivere. L'audit log resta com'è se
	// il backup non lo contiene.
	Forza bool
}

// Ripristina legge un backup da r (gzip o JSON Lines in chiaro) e lo scrive
// in db. Crea le tabelle mancanti; rifiuta un database con dei dati
// (ErrNonVuoto) se non con Forza. Scrive tutto in una transazione: se il file
// è troncato, corrotto o non entra nel database, non resta scritto nulla.
func Ripristina(ctx context.Context, db *gorm.DB, r io.Reader, op OpzioniRipristino) (Riepilogo, error) {
	rie := Riepilogo{Righe: map[string]int64{}}
	in, err := apri(r)
	if err != nil {
		return rie, err
	}
	dec := json.NewDecoder(in)
	dec.UseNumber()

	var testa Intestazione
	if err := dec.Decode(&testa); err != nil {
		return rie, fmt.Errorf("intestazione del backup illeggibile: %w", err)
	}
	if testa.Formato != Formato {
		return rie, fmt.Errorf("il file non è un backup di checkmate (format %q)", testa.Formato)
	}
	if testa.Versione < 1 || testa.Versione > Versione {
		return rie, fmt.Errorf("versione del backup %d non supportata: questo checkmate legge fino alla %d", testa.Versione, Versione)
	}

	db = db.WithContext(ctx)
	if err := Migrate(db); err != nil {
		return rie, err
	}

	// Le tabelle del file, nell'ordine e con lo schema di questa versione.
	conosciute := map[string]*schema.Schema{}
	ordine := map[string]int{}
	for i, t := range tabelle {
		s, err := schemaDi(db, t.modello)
		if err != nil {
			return rie, err
		}
		conosciute[s.Table] = s
		ordine[s.Table] = i
	}
	nelFile := map[string]bool{}
	for _, nome := range testa.Tabelle {
		if _, ok := conosciute[nome]; !ok {
			return rie, fmt.Errorf("il backup contiene la tabella sconosciuta %q", nome)
		}
		if nelFile[nome] {
			return rie, fmt.Errorf("il backup elenca due volte la tabella %q", nome)
		}
		nelFile[nome] = true
	}
	rie.Tabelle = testa.Tabelle

	// Le tabelle che il ripristino sostituisce: tutte, tranne l'audit log se
	// il backup non lo porta (non si cancella la traccia di chi ha fatto
	// cosa per un ripristino che non la rimpiazza).
	var daSostituire []*schema.Schema
	for _, t := range tabelle {
		s := conosciute[mustTable(db, t.modello)]
		if t.gruppo == GruppoAudit && !nelFile[s.Table] {
			continue
		}
		daSostituire = append(daSostituire, s)
	}

	if !op.Forza {
		var piene []string
		for _, s := range daSostituire {
			if s.Table == catalogo {
				continue
			}
			var n int64
			if err := db.Unscoped().Table(s.Table).Count(&n).Error; err != nil {
				return rie, fmt.Errorf("conteggio della tabella %s: %w", s.Table, err)
			}
			if n > 0 {
				piene = append(piene, fmt.Sprintf("%s (%d)", s.Table, n))
			}
		}
		if len(piene) > 0 {
			return rie, fmt.Errorf("%w: %s; usa --force per sostituirne il contenuto", ErrNonVuoto, strings.Join(piene, ", "))
		}
	}

	err = db.Transaction(func(tx *gorm.DB) error {
		// Prima le sessioni: puntano agli utenti, che stanno per cambiare.
		for _, m := range escluse {
			if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Unscoped().Delete(m).Error; err != nil {
				return fmt.Errorf("svuotamento delle sessioni: %w", err)
			}
		}
		for i := len(daSostituire) - 1; i >= 0; i-- {
			s := daSostituire[i]
			if err := tx.Session(&gorm.Session{AllowGlobalUpdate: true}).Unscoped().Table(s.Table).Delete(reflect.New(s.ModelType).Interface()).Error; err != nil {
				return fmt.Errorf("svuotamento della tabella %s: %w", s.Table, err)
			}
		}
		chiusura, err := scriviRighe(ctx, tx, dec, testa, conosciute, ordine, rie.Righe)
		if err != nil {
			return err
		}
		if err := verificaChiusura(chiusura, testa, rie.Righe); err != nil {
			return err
		}
		if tx.Dialector.Name() == "postgres" {
			return riallineaSequenze(tx, testa.Tabelle, conosciute)
		}
		return nil
	})
	return rie, err
}

// mustTable è il nome della tabella di un modello già analizzato senza errori.
func mustTable(db *gorm.DB, modello any) string {
	s, _ := schemaDi(db, modello)
	return s.Table
}

// apri riconosce il gzip dai primi due byte; altrimenti legge il JSON Lines
// così com'è.
func apri(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	testa, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("lettura del backup: %w", err)
	}
	if len(testa) == 2 && testa[0] == 0x1f && testa[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("backup compresso illeggibile: %w", err)
		}
		return zr, nil
	}
	return br, nil
}
