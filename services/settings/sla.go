package settings

import (
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"gorm.io/gorm"
)

// chiaveSLA è la riga della politica di scadenza dei finding. Non contiene
// segreti: il valore è il JSON di findings.SLA.
const chiaveSLA = "sla"

// SLAImpostata è la politica come la vede la console.
type SLAImpostata struct {
	// Policy è la politica in uso: quella salvata o, se non c'è, i default.
	Policy findings.SLA `json:"policy"`
	// Default sono i giorni predefiniti, per il pulsante di ripristino.
	Default findings.SLA `json:"default"`
	// Custom dice se c'è una politica salvata dalla console.
	Custom    bool       `json:"custom"`
	MaxDays   int        `json:"max_days"`
	UpdatedAt *time.Time `json:"updated_at"`
	UpdatedBy string     `json:"updated_by"`
}

// AggiornaSLA è il body di PUT /api/settings/sla: i giorni per gravità,
// tutti obbligatori (0 = nessuna scadenza). Un campo dimenticato non deve
// diventare "nessuna scadenza" in silenzio.
type AggiornaSLA struct {
	Critical *int `json:"critical"`
	High     *int `json:"high"`
	Medium   *int `json:"medium"`
	Low      *int `json:"low"`
	Info     *int `json:"info"`
}

// Politica valida l'aggiornamento e lo converte.
func (in AggiornaSLA) Politica() (findings.SLA, error) {
	campi := []struct {
		nome string
		v    *int
	}{{"critical", in.Critical}, {"high", in.High}, {"medium", in.Medium}, {"low", in.Low}, {"info", in.Info}}
	for _, c := range campi {
		if c.v == nil {
			return findings.SLA{}, invalida("manca %s: indica i giorni per ogni gravità (0 = nessuna scadenza)", c.nome)
		}
	}
	p := findings.SLA{Critical: *in.Critical, High: *in.High, Medium: *in.Medium, Low: *in.Low, Info: *in.Info}
	if err := p.Valida(); err != nil {
		return findings.SLA{}, invalida("%s", err.Error())
	}
	return p, nil
}

func (s *Store) leggiSLA() (findings.SLA, *model.Setting, error) {
	var row model.Setting
	if err := s.db.Where("name = ?", chiaveSLA).Limit(1).Find(&row).Error; err != nil {
		return findings.DefaultSLA(), nil, err
	}
	if row.Name == "" {
		return findings.DefaultSLA(), nil, nil
	}
	var p findings.SLA
	if err := json.Unmarshal([]byte(row.Value), &p); err != nil {
		return findings.DefaultSLA(), nil, fmt.Errorf("impostazione sla illeggibile: %w", err)
	}
	if err := p.Valida(); err != nil {
		return findings.DefaultSLA(), nil, fmt.Errorf("impostazione sla non valida: %w", err)
	}
	return p, &row, nil
}

// SLA ritorna la politica in uso con chi l'ha cambiata.
func (s *Store) SLA() (SLAImpostata, error) {
	p, row, err := s.leggiSLA()
	if err != nil {
		return SLAImpostata{}, err
	}
	out := SLAImpostata{Policy: p, Default: findings.DefaultSLA(), Custom: row != nil, MaxDays: findings.MaxGiorniSLA}
	if row != nil {
		t := row.UpdatedAt
		out.UpdatedAt, out.UpdatedBy = &t, row.UpdatedBy
	}
	return out, nil
}

// AggiornaSLA salva la politica. actor è chi la cambia, per updated_by.
func (s *Store) AggiornaSLA(in AggiornaSLA, actor string) (SLAImpostata, error) {
	p, err := in.Politica()
	if err != nil {
		return SLAImpostata{}, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return SLAImpostata{}, err
	}
	row := model.Setting{Name: chiaveSLA, Value: string(b), UpdatedBy: actor, UpdatedAt: time.Now().UTC()}
	if err := s.db.Save(&row).Error; err != nil {
		return SLAImpostata{}, err
	}
	return s.SLA()
}

// RipristinaSLA cancella la politica salvata: tornano i default.
func (s *Store) RipristinaSLA() (SLAImpostata, error) {
	if err := s.db.Where("name = ?", chiaveSLA).Delete(&model.Setting{}).Error; err != nil && err != gorm.ErrRecordNotFound {
		return SLAImpostata{}, err
	}
	return s.SLA()
}

// PoliticaSLA è la politica per findings.Store.SetSLA. Se la riga non si
// legge vale il default, e l'errore finisce nel log: meglio scadenze
// predefinite che una lista dei finding in errore.
func (s *Store) PoliticaSLA() findings.SLA {
	p, _, err := s.leggiSLA()
	if err != nil {
		logger.LogErrorWithLine(err, "lettura della politica SLA: uso i default")
	}
	return p
}
