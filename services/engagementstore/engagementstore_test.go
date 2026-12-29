package engagementstore

import (
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func init() { logger.InitLogger() }

func nuovoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ing.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Engagement{}, &model.Setting{}))
	return db
}

// reqValida è una richiesta minima valida.
func reqValida() Richiesta {
	return Richiesta{
		Team: "rosso", Nome: "Ingaggio di prova",
		Targets: []string{"app.example.com", "10.0.0.0/24"},
		Livello: string(policy.IntrusivitaPassivo),
	}
}

// TestValida controlla la validazione: team, nome, target, finestre, livello e
// riferimenti ai segreti.
func TestValida(t *testing.T) {
	casi := map[string]func(*Richiesta){
		"team mancante":       func(r *Richiesta) { r.Team = "" },
		"team non valido":     func(r *Richiesta) { r.Team = "Team Rosso!" },
		"nome mancante":       func(r *Richiesta) { r.Nome = "   " },
		"nome con a capo":     func(r *Richiesta) { r.Nome = "riga1\nriga2" },
		"nessun target":       func(r *Richiesta) { r.Targets = nil },
		"target jolly":        func(r *Richiesta) { r.Targets = []string{"*"} },
		"rete troppo ampia":   func(r *Richiesta) { r.Targets = []string{"10.0.0.0/8"} },
		"finestra senza fuso": func(r *Richiesta) { r.Finestre = []string{"lun-ven 08:00-19:00"} },
		"livello sconosciuto": func(r *Richiesta) { r.Livello = "aggressivo" },
		"livello distruttivo": func(r *Richiesta) { r.Livello = string(policy.IntrusivitaDistruttivo) },
		"segreto senza host":  func(r *Richiesta) { r.RiferimentiSegreti = []string{"TOKEN"} },
		"segreto nome errato": func(r *Richiesta) { r.RiferimentiSegreti = []string{"1TOKEN@host.example.com"} },
	}
	for nome, rompi := range casi {
		t.Run(nome, func(t *testing.T) {
			r := reqValida()
			rompi(&r)
			if _, err := valida(r); err == nil {
				t.Fatalf("%s: atteso un errore di validazione", nome)
			}
		})
	}

	// Una richiesta valida con finestra, livello attivo e segreto legato passa,
	// e i campi si normalizzano (target in ordine, team in minuscolo).
	r := reqValida()
	r.Team = "ROSSO"
	r.Finestre = []string{"lun-ven 08:00-19:00 Europe/Rome"}
	r.Livello = string(policy.IntrusivitaAttivo)
	r.RiferimentiSegreti = []string{"SSH_PW@*.corp.example.com"}
	e, err := valida(r)
	require.NoError(t, err)
	require.Equal(t, "rosso", e.Team)
	require.Equal(t, string(policy.IntrusivitaAttivo), e.Livello)
	require.Contains(t, e.Targets, "app.example.com")
	require.NotEmpty(t, e.Finestre)
	require.Equal(t, "SSH_PW@*.corp.example.com", e.RiferimentiSegreti)
}
