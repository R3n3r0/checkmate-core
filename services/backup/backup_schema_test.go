package backup

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
)

// TestTabelleComeLaMigrazione: ogni modello migrato all'avvio del server
// (services/startup) è nel backup o fra le escluse. Una tabella nuova
// dimenticata qui sparirebbe in silenzio da ogni backup.
func TestTabelleComeLaMigrazione(t *testing.T) {
	// Gli AutoMigrate ora vivono in services/startup/migrations: la baseline
	// elenca i modelli, migrator.go aggiunge schema_migrations. Si leggono
	// tutti i .go (non _test.go) della cartella.
	dir := filepath.Join("..", "startup", "migrations")
	entry, err := os.ReadDir(dir)
	require.NoError(t, err)
	var src []byte
	for _, e := range entry {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			require.NoError(t, err)
			src = append(src, b...)
		}
	}
	var migrati []string
	visti := map[string]bool{}
	for _, m := range regexp.MustCompile(`AutoMigrate\(&model\.(\w+)\{\}\)`).FindAllStringSubmatch(string(src), -1) {
		// Un modello può essere ri-migrato da una migrazione successiva (es.
		// Approval in 0002, per aggiungere una colonna): conta una volta sola.
		if visti[m[1]] {
			continue
		}
		visti[m[1]] = true
		migrati = append(migrati, m[1])
	}
	require.NotEmpty(t, migrati)
	var noti []string
	for _, tb := range tabelle {
		noti = append(noti, nomeTipo(tb.modello))
	}
	for _, m := range escluse {
		noti = append(noti, nomeTipo(m))
	}
	sort.Strings(migrati)
	sort.Strings(noti)
	assert.Equal(t, migrati, noti)
}

// TestTestoSenzaLimiteSuMySQL: nessuna colonna di testo delle tabelle del
// backup deve diventare TEXT (64 KiB) o TINYTEXT su MySQL. Con "type:text" nel
// tag succedeva: un run con l'output di nuclei o nmap oltre i 64 KiB non si
// salvava su MySQL, e un backup fatto su SQLite o Postgres, dove text non ha
// limiti, falliva al ripristino su MySQL con "Data too long for column".
// I varchar dichiarati con la loro dimensione vanno bene: il limite è voluto.
func TestTestoSenzaLimiteSuMySQL(t *testing.T) {
	my := mysql.Dialector{Config: &mysql.Config{}}
	db := nuovoDB(t, "schema.db")
	modelli := append([]any{}, escluse...)
	for _, tb := range tabelle {
		modelli = append(modelli, tb.modello)
	}
	for _, m := range modelli {
		s, err := schemaDi(db, m)
		require.NoError(t, err)
		for _, f := range s.Fields {
			// Solo le stringhe: per i tempi DataTypeOf vorrebbe la
			// configurazione completa del driver, e qui non servono.
			if f.DBName == "" || f.IndirectFieldType.Kind() != reflect.String {
				continue
			}
			switch tipo := strings.ToLower(my.DataTypeOf(f)); tipo {
			case "text", "tinytext":
				t.Errorf("%s.%s diventa %s su MySQL: togli type:text dal tag (GORM sceglie longtext su MySQL, text altrove)", s.Table, f.DBName, tipo)
			}
		}
	}
}
