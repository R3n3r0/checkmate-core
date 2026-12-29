package settings

import (
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/notifier"
	"gorm.io/gorm"
)

// chiaveNotifica è la riga della notifica lato server delle richieste di
// approvazione della policy. Non contiene segreti: il valore è il JSON di
// notifier.Config, dove i segreti sono solo NOMI di variabili d'ambiente.
const chiaveNotifica = "approvals_notify"

// NotificaImpostata è la configurazione come la vede la console. Non contiene
// segreti (la Config ha solo i nomi delle variabili d'ambiente).
type NotificaImpostata struct {
	// Config è la configurazione in uso: quella salvata o, se non c'è, i
	// default (notifica spenta).
	Config notifier.Config `json:"config"`
	// Default è la configurazione predefinita, per il pulsante di ripristino.
	Default notifier.Config `json:"default"`
	// Custom dice se c'è una configurazione salvata dalla console.
	Custom    bool       `json:"custom"`
	UpdatedAt *time.Time `json:"updated_at"`
	UpdatedBy string     `json:"updated_by"`
}

func (s *Store) leggiNotifica() (notifier.Config, *model.Setting, error) {
	var row model.Setting
	if err := s.db.Where("name = ?", chiaveNotifica).Limit(1).Find(&row).Error; err != nil {
		return notifier.Default(), nil, err
	}
	if row.Name == "" {
		return notifier.Default(), nil, nil
	}
	var c notifier.Config
	if err := json.Unmarshal([]byte(row.Value), &c); err != nil {
		return notifier.Default(), nil, fmt.Errorf("impostazione %s illeggibile: %w", chiaveNotifica, err)
	}
	c.Normalizza()
	return c, &row, nil
}

// Notifica ritorna la configurazione in uso con chi l'ha cambiata.
func (s *Store) Notifica() (NotificaImpostata, error) {
	c, row, err := s.leggiNotifica()
	if err != nil {
		return NotificaImpostata{}, err
	}
	out := NotificaImpostata{Config: c, Default: notifier.Default(), Custom: row != nil}
	if row != nil {
		t := row.UpdatedAt
		out.UpdatedAt, out.UpdatedBy = &t, row.UpdatedBy
	}
	return out, nil
}

// AggiornaNotifica valida e salva la configurazione. actor è chi la cambia,
// per updated_by. Gli errori di validazione sono avvolti in ErrValidazione,
// così il controller risponde 400.
func (s *Store) AggiornaNotifica(in notifier.Config, actor string) (NotificaImpostata, error) {
	if err := in.Valida(); err != nil {
		return NotificaImpostata{}, avvolgiNotifica(err)
	}
	b, err := json.Marshal(in)
	if err != nil {
		return NotificaImpostata{}, err
	}
	row := model.Setting{Name: chiaveNotifica, Value: string(b), UpdatedBy: actor, UpdatedAt: time.Now().UTC()}
	if err := s.db.Save(&row).Error; err != nil {
		return NotificaImpostata{}, err
	}
	return s.Notifica()
}

// RipristinaNotifica cancella la configurazione salvata: torna il default
// (notifica spenta).
func (s *Store) RipristinaNotifica() (NotificaImpostata, error) {
	if err := s.db.Where("name = ?", chiaveNotifica).Delete(&model.Setting{}).Error; err != nil && err != gorm.ErrRecordNotFound {
		return NotificaImpostata{}, err
	}
	return s.Notifica()
}

// CandidataNotifica valida in e la ritorna normalizzata, senza salvarla:
// serve alla prova della notifica prima del salvataggio.
func (s *Store) CandidataNotifica(in notifier.Config) (notifier.Config, error) {
	if err := in.Valida(); err != nil {
		return notifier.Config{}, avvolgiNotifica(err)
	}
	return in, nil
}

// ConfigNotifica è la configurazione in uso per il notifier (services/notifier):
// la rilegge a ogni invio, così una modifica dalla console vale subito. Se la
// riga non si legge vale il default (spenta) e l'errore finisce nel log:
// meglio nessuna notifica che un errore che blocchi l'apertura di una
// richiesta.
func (s *Store) ConfigNotifica() (notifier.Config, error) {
	c, _, err := s.leggiNotifica()
	if err != nil {
		logger.LogErrorWithLine(err, "lettura della configurazione della notifica di approvazione: uso i default")
		return notifier.Default(), nil
	}
	return c, nil
}

// avvolgiNotifica porta un errore di notifier.ErrValidazione sotto
// settings.ErrValidazione, così il controller lo gestisce come gli altri.
func avvolgiNotifica(err error) error {
	return fmt.Errorf("%w: %s", ErrValidazione, messaggioValidazione(err))
}

// messaggioValidazione toglie il prefisso di notifier.ErrValidazione dal
// messaggio, lasciando il motivo.
func messaggioValidazione(err error) string {
	msg := err.Error()
	pre := notifier.ErrValidazione.Error() + ": "
	if len(msg) > len(pre) && msg[:len(pre)] == pre {
		return msg[len(pre):]
	}
	return msg
}
