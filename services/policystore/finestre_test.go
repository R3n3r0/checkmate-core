package policystore

import (
	"fmt"
	"strings"
	"testing"
	"time"

	// Come nel main del server: i fusi non dipendono dalla macchina.
	_ "time/tzdata"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"gorm.io/gorm"
)

func TestValidazioneFinestre(t *testing.T) {
	s := NewStore(dbDiProva(t))
	ok := Richiesta{Name: "r", Team: "*", Effects: []string{"intrusive"}, Windows: []string{"lun-ven 08:00-19:00 Europe/Rome"}}
	molte := make([]string, MaxFinestre+1)
	for k := range molte {
		molte[k] = fmt.Sprintf("lun %02d:00-%02d:30 UTC", k, k)
	}
	casi := map[string]func(r *Richiesta){
		"sintassi":                 func(r *Richiesta) { r.Windows = []string{"lun-ven 8-19 Europe/Rome"} },
		"senza fuso":               func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00"} },
		"fuso inesistente":         func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00 Europe/Atlantide"} },
		"fuso della macchina":      func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00 Local"} },
		"fuso minuscolo":           func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00 europe/rome"} },
		"fuso Etc/GMT+N":           func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00 Etc/GMT+1"} },
		"abbreviazione":            func(r *Richiesta) { r.Windows = []string{"lun-ven 08:00-19:00 CET"} },
		"vuota":                    func(r *Richiesta) { r.Windows = []string{""} },
		"troppe":                   func(r *Richiesta) { r.Windows = molte },
		"outside senza finestre":   func(r *Richiesta) { r.Windows, r.OutsideWindows = nil, true },
		"solo finestre":            func(r *Richiesta) { r.Effects = nil },
		"su un ambito autorizzato": func(r *Richiesta) { r.Effects, r.Outcome, r.Targets = nil, "consenti", []string{"a.example.com"} },
	}
	for nome, modifica := range casi {
		r := ok
		modifica(&r)
		_, err := s.Crea(r, "admin")
		assert.ErrorIs(t, err, ErrNonValido, nome)
	}
	_, err := s.Crea(Richiesta{Name: "x", Team: "*", Effects: []string{"intrusive"}, Windows: []string{"lun 08:00-19:00 Mars/Olympus"}}, "admin")
	assert.Contains(t, err.Error(), "windows: ")
	assert.Contains(t, err.Error(), "sconosciuto")

	// Venti finestre si accettano; i doppioni (anche scritti in un altro
	// modo) contano una volta.
	_, err = s.Crea(Richiesta{Name: "venti", Team: "*", Effects: []string{"intrusive"}, Windows: append(molte[:MaxFinestre:MaxFinestre], "mon 00:00-00:30 UTC")}, "admin")
	require.NoError(t, err)

	// La forma salvata: testo canonico, senza doppioni, nell'ordine dato.
	v, err := s.Crea(Richiesta{
		Name: "niente-invasivi-in-orario", Team: "*", Effects: []string{"intrusive"},
		Windows: []string{"Mon-Fri 08:00-19:00 Europe/Rome", " sab,dom  10:00-12:00 UTC", "lun-ven 08:00-19:00 Europe/Rome"},
	}, "admin")
	require.NoError(t, err)
	assert.Equal(t, []string{"lun-ven 08:00-19:00 Europe/Rome", "sab,dom 10:00-12:00 UTC"}, v.Windows)
	assert.False(t, v.OutsideWindows)

	// Una regola senza finestre ha la lista vuota, non null.
	v, err = s.Crea(Richiesta{Name: "sempre", Team: "*", Effects: []string{"intrusive"}}, "admin")
	require.NoError(t, err)
	assert.Equal(t, []string{}, v.Windows)
}

// TestFinestreRoundTrip: le finestre passano dal DB alla vista, all'elenco e
// alla decisione; l'aggiornamento le cambia e le toglie.
func TestFinestreRoundTrip(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	require.NoError(t, s.Carica())
	v, err := s.Crea(Richiesta{
		Name: "manutenzione", Team: "web", Effects: []string{"intrusive"},
		Windows: []string{"sab 22:00-06:00 Europe/Rome"}, OutsideWindows: true,
	}, "admin")
	require.NoError(t, err)

	var riga model.PolicyRule
	require.NoError(t, db.First(&riga, v.DBID).Error)
	assert.Equal(t, "sab 22:00-06:00 Europe/Rome", riga.Windows)
	assert.True(t, riga.OutsideWindows)

	elenco, err := s.Lista(senzaEnv)
	require.NoError(t, err)
	require.Len(t, elenco, 1)
	assert.Equal(t, []string{"sab 22:00-06:00 Europe/Rome"}, elenco[0].Windows)
	assert.True(t, elenco[0].OutsideWindows)

	roma, _ := time.LoadLocation("Europe/Rome")
	lunedi := intrusivo
	lunedi.Quando = time.Date(2026, 11, 30, 10, 0, 0, 0, roma)
	domenica := intrusivo
	domenica.Quando = time.Date(2026, 12, 6, 3, 0, 0, 0, roma)
	d := s.Insieme(senzaEnv).Decidi(lunedi)
	assert.Equal(t, policy.EsitoNega, d.Esito)
	assert.Equal(t, `la regola "manutenzione" nega l'effetto intrusive (fuori dalle finestre sab 22:00-06:00 Europe/Rome)`, d.Motivo)
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(domenica).Esito)

	// Con più finestre la colonna le separa con ";", e le virgole dei giorni
	// restano.
	v, ok, err := s.Aggiorna(v.DBID, Richiesta{
		Name: "manutenzione", Team: "web", Effects: []string{"intrusive"},
		Windows: []string{"lun-ven 08:00-19:00 Europe/Rome", "sab,dom 00:00-24:00 UTC"},
	}, "admin")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, db.First(&riga, v.DBID).Error)
	assert.Equal(t, "lun-ven 08:00-19:00 Europe/Rome;sab,dom 00:00-24:00 UTC", riga.Windows)
	assert.False(t, riga.OutsideWindows)
	d = s.Insieme(senzaEnv).Decidi(lunedi)
	assert.Equal(t, policy.EsitoNega, d.Esito)
	assert.Contains(t, d.Motivo, "(finestra lun-ven 08:00-19:00 Europe/Rome)")
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(domenica).Esito)
	sera := intrusivo
	sera.Quando = time.Date(2026, 11, 30, 20, 0, 0, 0, roma)
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(sera).Esito)

	// Senza finestre la regola vale sempre.
	_, _, err = s.Aggiorna(v.DBID, Richiesta{Name: "manutenzione", Team: "web", Effects: []string{"intrusive"}}, "admin")
	require.NoError(t, err)
	require.NoError(t, db.First(&riga, v.DBID).Error)
	assert.Equal(t, "", riga.Windows)
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(sera).Esito)
}

// TestFinestreIllegibili: una finestra cambiata a mano nel DB che non si
// legge restringe: senza outside_windows la regola vale sempre, con
// outside_windows si salta solo quella finestra.
func TestFinestreIllegibili(t *testing.T) {
	db := dbDiProva(t)
	s := NewStore(db)
	roma, _ := time.LoadLocation("Europe/Rome")
	sera := intrusivo
	sera.Quando = time.Date(2026, 11, 30, 20, 0, 0, 0, roma)
	sabato := intrusivo
	sabato.Quando = time.Date(2026, 12, 5, 23, 0, 0, 0, roma)

	require.NoError(t, db.Create(&model.PolicyRule{
		Name: "in-orario", Team: "*", Effects: "intrusive", Outcome: "nega", Enabled: true,
		Windows: "lun-ven 08:00-19:00 Europe/Rome;lun 99:00-10:00 UTC",
	}).Error)
	require.NoError(t, s.Carica())
	d := s.Insieme(senzaEnv).Decidi(sera)
	assert.Equal(t, policy.EsitoNega, d.Esito, "fuori orario ma con una finestra illeggibile")
	assert.False(t, strings.Contains(d.Motivo, "finestra"), d.Motivo)

	require.NoError(t, db.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&model.PolicyRule{}).Error)
	require.NoError(t, db.Create(&model.PolicyRule{
		Name: "manutenzione", Team: "*", Effects: "intrusive", Outcome: "nega", Enabled: true,
		Windows: "sab 22:00-06:00 Europe/Rome;dom 01:00-02:00 Mars/Olympus", OutsideWindows: true,
	}).Error)
	require.NoError(t, s.Carica())
	assert.Equal(t, policy.EsitoConsenti, s.Insieme(senzaEnv).Decidi(sabato).Esito)
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(sera).Esito)

	require.NoError(t, db.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&model.PolicyRule{}).Error)
	require.NoError(t, db.Create(&model.PolicyRule{
		Name: "manutenzione", Team: "*", Effects: "intrusive", Outcome: "nega", Enabled: true,
		Windows: "rotta", OutsideWindows: true,
	}).Error)
	require.NoError(t, s.Carica())
	assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(sabato).Esito)

	// Una riga salvata con un fuso che ora si rifiuta (minuscole accettate da
	// macOS, Etc/GMT+N, un'abbreviazione) vale come una illeggibile.
	for _, fuso := range []string{"europe/rome", "Etc/GMT-1", "CET"} {
		require.NoError(t, db.Session(&gorm.Session{AllowGlobalUpdate: true}).Delete(&model.PolicyRule{}).Error)
		require.NoError(t, db.Create(&model.PolicyRule{
			Name: "in-orario", Team: "*", Effects: "intrusive", Outcome: "nega", Enabled: true,
			Windows: "lun-ven 08:00-19:00 " + fuso,
		}).Error)
		require.NoError(t, s.Carica())
		assert.Equal(t, policy.EsitoNega, s.Insieme(senzaEnv).Decidi(sera).Esito, fuso)
	}
}
