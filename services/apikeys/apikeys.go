// Package apikeys gestisce i token API creati dalla console: al posto di
// API_TOKEN, che vale operator su tutto, un amministratore dà a ogni
// automazione un token suo, con un nome, un ruolo (operator o viewer), una
// scadenza e, se serve, i team (services/accesso) entro cui lavora. Un
// token si revoca da solo, senza cambiare quello degli altri.
//
// Del token si salva lo sha256: chi legge il database non lo usa. Il token
// si vede una volta, quando si crea.
package apikeys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// Prefisso apre ogni token: si riconosce a colpo d'occhio (anche dagli
// scanner di segreti) e Guard non cerca nel database un Bearer che non lo
// ha.
const Prefisso = "cmk_"

// Limiti.
const (
	MaxToken        = 200
	MaxNome         = 100
	MaxGiorni       = 366
	DefaultGiorni   = 90
	aggiornaUsoOgni = time.Minute
)

// ErrNonValido è un errore della richiesta (400).
var ErrNonValido = errors.New("richiesta non valida")

// Store legge e scrive i token.
type Store struct {
	db  *gorm.DB
	now func() time.Time
}

// NewStore crea lo store.
func NewStore(db *gorm.DB) *Store { return &Store{db: db, now: time.Now} }

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Crea valida la richiesta e salva un token nuovo. Ritorna il token in
// chiaro, che non si potrà più rileggere.
func (s *Store) Crea(req Richiesta, actor string) (string, Vista, error) {
	nome := strings.TrimSpace(req.Name)
	if nome == "" || utf8.RuneCountInString(nome) > MaxNome || strings.ContainsAny(nome, "\r\n\t") {
		return "", Vista{}, fmt.Errorf("%w: name obbligatorio, al massimo %d caratteri su una riga", ErrNonValido, MaxNome)
	}
	switch req.Role {
	case model.RoleOperator, model.RoleViewer:
	default:
		return "", Vista{}, fmt.Errorf("%w: role deve essere operator o viewer (le operazioni da amministratore restano ad ADMIN_TOKEN e alle persone)", ErrNonValido)
	}
	var teams []string
	for _, t := range req.Teams {
		n := accesso.Normalizza(t)
		if n == "" {
			return "", Vista{}, fmt.Errorf("%w: team %q non valido: minuscole, cifre, - e _", ErrNonValido, t)
		}
		teams = append(teams, n)
	}
	if !req.PerTeam && len(teams) > 0 {
		return "", Vista{}, fmt.Errorf("%w: teams vale solo con per_team", ErrNonValido)
	}
	teams = accesso.PerTeam(teams).Team
	if len(teams) > accesso.MaxTeam {
		return "", Vista{}, fmt.Errorf("%w: al massimo %d team", ErrNonValido, accesso.MaxTeam)
	}
	giorni := req.ExpiresDays
	if giorni == 0 {
		giorni = DefaultGiorni
	}
	if giorni < 1 || giorni > MaxGiorni {
		return "", Vista{}, fmt.Errorf("%w: expires_days fra 1 e %d", ErrNonValido, MaxGiorni)
	}
	var n int64
	if err := s.db.Model(&model.APIKey{}).Count(&n).Error; err != nil {
		return "", Vista{}, err
	}
	if n >= MaxToken {
		return "", Vista{}, fmt.Errorf("%w: ci sono già %d token, revocane qualcuno", ErrNonValido, MaxToken)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", Vista{}, err
	}
	token := Prefisso + base64.RawURLEncoding.EncodeToString(b)
	now := s.now().UTC()
	scade := now.Add(time.Duration(giorni) * 24 * time.Hour)
	k := model.APIKey{
		Name: nome, TokenHash: hash(token), Prefix: token[:len(Prefisso)+6],
		Role: req.Role, PerTeam: req.PerTeam, Teams: strings.Join(teams, ","),
		CreatedBy: actor, CreatedAt: now, ExpiresAt: &scade,
	}
	if len(k.CreatedBy) > 320 {
		k.CreatedBy = k.CreatedBy[:320]
	}
	if err := s.db.Create(&k).Error; err != nil {
		return "", Vista{}, err
	}
	return token, VistaDi(k), nil
}

// Lista ritorna i token, dal più recente.
func (s *Store) Lista() ([]Vista, error) {
	var righe []model.APIKey
	if err := s.db.Order("id DESC").Limit(MaxToken).Find(&righe).Error; err != nil {
		return nil, err
	}
	out := make([]Vista, 0, len(righe))
	for _, k := range righe {
		out = append(out, VistaDi(k))
	}
	return out, nil
}

// Revoca cancella un token. false se non c'era.
func (s *Store) Revoca(id uint) (bool, error) {
	res := s.db.Delete(&model.APIKey{}, id)
	return res.RowsAffected > 0, res.Error
}

// Risolvi riconosce un token: la riga, se esiste e non è scaduto. Aggiorna
// l'ultimo uso al più una volta al minuto.
func (s *Store) Risolvi(token string) (model.APIKey, bool) {
	if !strings.HasPrefix(token, Prefisso) || len(token) > 200 {
		return model.APIKey{}, false
	}
	var k model.APIKey
	if err := s.db.Where("token_hash = ?", hash(token)).Take(&k).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			logger.LogErrorWithLine(err, "token API: lettura")
		}
		return model.APIKey{}, false
	}
	now := s.now().UTC()
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return model.APIKey{}, false
	}
	switch k.Role {
	case model.RoleOperator, model.RoleViewer:
	default:
		return model.APIKey{}, false
	}
	if k.LastUsed == nil || now.Sub(*k.LastUsed) >= aggiornaUsoOgni {
		if err := s.db.Model(&model.APIKey{}).Where("id = ?", k.ID).Update("last_used", now).Error; err != nil {
			logger.LogErrorWithLine(err, "token API: ultimo uso")
		}
	}
	return k, true
}
