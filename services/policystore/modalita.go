package policystore

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// ModalitaTeam è la modalità del controllo dei bersagli di un team come la
// mostra la console.
type ModalitaTeam struct {
	// Team è "*" (la modalità dei team senza una propria) o un team.
	Team      string    `json:"team"`
	Mode      string    `json:"mode"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// modalitaDi converte le righe nella mappa dell'Insieme. Una modalità
// sconosciuta (una riga cambiata a mano) vale "registra": chi l'ha scritta
// voleva accendere il controllo, ma "applica" non si dà senza averlo
// scelto. Senza applica (ApplicaDisponibile a false) anche una riga
// "applica" vale "registra". Entrambe si loggano.
func modalitaDi(righe []model.PolicyTargetMode, applica bool) map[string]policy.Modalita {
	if len(righe) == 0 {
		return nil
	}
	out := make(map[string]policy.Modalita, len(righe))
	for _, r := range righe {
		m := policy.Modalita(r.Mode)
		switch {
		case !slices.Contains(policy.ModalitaNote, m):
			logger.LogInfo(fmt.Sprintf("ATTENZIONE policy: modalità %q del team %q sconosciuta: vale %q", r.Mode, r.Team, policy.ModalitaRegistra))
			m = policy.ModalitaRegistra
		case m == policy.ModalitaApplica && !applica:
			logger.LogInfo(fmt.Sprintf("ATTENZIONE policy: la modalità %q del team %q non è disponibile: vale %q", r.Mode, r.Team, policy.ModalitaRegistra))
			m = policy.ModalitaRegistra
		}
		out[strings.ToLower(r.Team)] = m
	}
	return out
}

// teamModalita legge il team di una modalità: "*" o un nome di team valido,
// normalizzato.
func teamModalita(team string) (string, error) {
	t := strings.TrimSpace(team)
	if t == "*" {
		return t, nil
	}
	if n := accesso.Normalizza(t); n != "" {
		return n, nil
	}
	return "", fmt.Errorf("%w: il team deve essere \"*\" (la modalità di default) o il nome di un team: minuscole, cifre, - e _", ErrModalitaNonValida)
}

// ListaModalita ritorna le modalità salvate, in ordine di team ("*" per
// primo). Legge il DB, come Lista.
func (s *Store) ListaModalita() ([]ModalitaTeam, error) {
	var righe []model.PolicyTargetMode
	if err := s.db.Order("team").Find(&righe).Error; err != nil {
		return nil, err
	}
	out := make([]ModalitaTeam, 0, len(righe))
	for _, r := range righe {
		out = append(out, ModalitaTeam{Team: r.Team, Mode: r.Mode, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// ImpostaModalita salva la modalità del team (creandola o sostituendola) e
// ricarica la memoria.
func (s *Store) ImpostaModalita(team, modo, actor string) (ModalitaTeam, error) {
	t, err := teamModalita(team)
	if err != nil {
		return ModalitaTeam{}, err
	}
	m := policy.Modalita(strings.TrimSpace(modo))
	if !slices.Contains(policy.ModalitaNote, m) {
		return ModalitaTeam{}, fmt.Errorf("%w: mode deve essere \"off\", \"registra\" o \"applica\"", ErrModalitaNonValida)
	}
	if m == policy.ModalitaApplica && !s.applica {
		return ModalitaTeam{}, ErrApplicaNonDisponibile
	}
	riga := model.PolicyTargetMode{Team: t, Mode: string(m), UpdatedBy: clip(actor, 320), UpdatedAt: s.now().UTC()}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var righe []model.PolicyTargetMode
		if err := tx.Where("team = ?", t).Limit(1).Find(&righe).Error; err != nil {
			return err
		}
		if len(righe) > 0 {
			riga.ID = righe[0].ID
		}
		if err := tx.Save(&riga).Error; err != nil {
			return err
		}
		return s.nuovaVersione(tx, actor)
	})
	if err != nil {
		return ModalitaTeam{}, err
	}
	s.ricarica()
	return ModalitaTeam{Team: riga.Team, Mode: riga.Mode, UpdatedBy: riga.UpdatedBy, UpdatedAt: riga.UpdatedAt}, nil
}

// EliminaModalita toglie la modalità del team, che torna a quella di "*" (o
// off). false se non c'era.
func (s *Store) EliminaModalita(team, actor string) (bool, error) {
	t, err := teamModalita(team)
	if err != nil {
		return false, err
	}
	trovata := false
	err = s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Where("team = ?", t).Delete(&model.PolicyTargetMode{})
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		trovata = true
		return s.nuovaVersione(tx, actor)
	})
	if err != nil || !trovata {
		return trovata, err
	}
	s.ricarica()
	return true, nil
}
