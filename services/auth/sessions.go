package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// touchEvery è ogni quanto si aggiorna last_seen: scriverlo a ogni richiesta
// costerebbe un UPDATE per chiamata, e la scadenza per inattività non ha
// bisogno di una precisione sotto il minuto.
const touchEvery = time.Minute

// Sessions salva le sessioni SSO nel database.
type Sessions struct {
	db   *gorm.DB
	idle time.Duration
	max  time.Duration
	now  func() time.Time
}

// NewSessions crea lo store con la scadenza per inattività (idle) e quella
// assoluta (max).
func NewSessions(db *gorm.DB, idle, max time.Duration) *Sessions {
	return &Sessions{db: db, idle: idle, max: max, now: time.Now}
}

// hashToken è lo sha256 dell'id della sessione: nel database c'è solo questo.
// Un id di 256 bit casuali non ha bisogno di un hash lento.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Create apre una sessione per l'utente, con i team del login, e ritorna
// l'id da mettere nel cookie.
func (s *Sessions) Create(u model.User, teams []string, emailVerified bool) (string, model.Session, error) {
	token, err := newToken()
	if err != nil {
		return "", model.Session{}, err
	}
	now := s.now().UTC()
	sess := model.Session{
		TokenHash:     hashToken(token),
		UserID:        u.ID,
		Subject:       u.Subject,
		Email:         u.Email,
		Name:          u.Name,
		Role:          u.Role,
		Teams:         strings.Join(teams, ","),
		EmailVerified: emailVerified,
		CreatedAt:     now,
		ExpiresAt:     now.Add(s.max),
		LastSeen:      now,
	}
	if err := s.db.Create(&sess).Error; err != nil {
		return "", model.Session{}, err
	}
	s.purge(now)
	return token, sess, nil
}

// Lookup ritorna la sessione dell'id, se esiste e non è scaduta, e ne
// aggiorna last_seen. Una sessione scaduta viene cancellata.
func (s *Sessions) Lookup(token string) (model.Session, bool) {
	if token == "" {
		return model.Session{}, false
	}
	var sess model.Session
	err := s.db.Where("token_hash = ?", hashToken(token)).Take(&sess).Error
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			logger.LogErrorWithLine(err, "sessioni: lettura")
		}
		return model.Session{}, false
	}
	now := s.now().UTC()
	if !now.Before(sess.ExpiresAt) || !now.Before(sess.LastSeen.Add(s.idle)) {
		s.db.Delete(&model.Session{}, sess.ID)
		return model.Session{}, false
	}
	if now.Sub(sess.LastSeen) >= touchEvery {
		sess.LastSeen = now
		if err := s.db.Model(&model.Session{}).Where("id = ?", sess.ID).Update("last_seen", now).Error; err != nil {
			logger.LogErrorWithLine(err, "sessioni: aggiornamento last_seen")
		}
	}
	return sess, true
}

// Delete chiude la sessione dell'id (logout). Un id sconosciuto non è un
// errore.
func (s *Sessions) Delete(token string) error {
	if token == "" {
		return nil
	}
	return s.db.Where("token_hash = ?", hashToken(token)).Delete(&model.Session{}).Error
}

// purge toglie le sessioni scadute. Gira a ogni login: le sessioni crescono
// solo con i login, quindi la tabella resta proporzionata agli utenti attivi.
func (s *Sessions) purge(now time.Time) {
	err := s.db.Where("expires_at <= ? OR last_seen <= ?", now, now.Add(-s.idle)).Delete(&model.Session{}).Error
	if err != nil {
		logger.LogErrorWithLine(err, "sessioni: pulizia delle scadute")
	}
}

// SalvaToken scrive i token dell'IdP (già cifrati) di una sessione.
func (s *Sessions) SalvaToken(id uint, refresh, idToken string) error {
	return s.db.Model(&model.Session{}).Where("id = ?", id).
		Updates(map[string]any{"refresh_token": refresh, "id_token": idToken}).Error
}

// Prenota riserva il ricontrollo della sessione a chi chiama: un UPDATE
// condizionato sul contatore, che riesce a una sola richiesta (e a una sola
// istanza) per giro. Con l'IdP che ruota i refresh token, due rinnovi
// insieme ne farebbero fallire uno, e l'utente uscirebbe.
func (s *Sessions) Prenota(sess model.Session) bool {
	now := s.now().UTC()
	res := s.db.Model(&model.Session{}).Where("id = ? AND reval_seq = ?", sess.ID, sess.RevalSeq).
		Updates(map[string]any{"reval_seq": sess.RevalSeq + 1, "revalidated_at": now})
	return res.Error == nil && res.RowsAffected == 1
}

// Aggiorna scrive l'esito di un ricontrollo riuscito.
func (s *Sessions) Aggiorna(id uint, role string, teams []string, refresh, idToken string) error {
	campi := map[string]any{"role": role, "teams": strings.Join(teams, ",")}
	if refresh != "" {
		campi["refresh_token"] = refresh
	}
	if idToken != "" {
		campi["id_token"] = idToken
	}
	return s.db.Model(&model.Session{}).Where("id = ?", id).Updates(campi).Error
}

// Aperte sono le sessioni non scadute, dalla più recente.
func (s *Sessions) Aperte() ([]model.Session, error) {
	now := s.now().UTC()
	var out []model.Session
	err := s.db.Omit("refresh_token", "id_token").
		Where("expires_at > ? AND last_seen > ?", now, now.Add(-s.idle)).
		Order("last_seen DESC").Limit(1000).Find(&out).Error
	return out, err
}

// Chiudi chiude la sessione con quell'ID (revoca dall'amministratore).
// Ritorna false se non c'era.
func (s *Sessions) Chiudi(id uint) (bool, error) {
	res := s.db.Delete(&model.Session{}, id)
	return res.RowsAffected > 0, res.Error
}

// ChiudiUtente chiude tutte le sessioni di un utente (subject). Ritorna
// quante.
func (s *Sessions) ChiudiUtente(subject string) (int64, error) {
	res := s.db.Where("subject = ?", subject).Delete(&model.Session{})
	return res.RowsAffected, res.Error
}

// EmailNonVerificata toglie la verifica dell'email a una sessione: l'IdP
// ora dice un'altra email, o non verificata.
func (s *Sessions) EmailNonVerificata(id uint) error {
	return s.db.Model(&model.Session{}).Where("id = ?", id).Update("email_verified", false).Error
}
