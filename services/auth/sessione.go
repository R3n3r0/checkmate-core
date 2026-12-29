package auth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
)

// Login decide il ruolo dell'identità, aggiorna l'utente e apre la sessione.
// Ritorna l'id per il cookie.
func (s *Service) Login(id Identity) (string, model.Session, error) {
	if !s.Cfg.EmailAllowed(id.Email, id.EmailVerified) {
		return "", model.Session{}, ErrEmailDomain
	}
	role := s.Cfg.MapRole(id.Groups)
	if role == "" {
		return "", model.Session{}, ErrNoRole
	}
	u := model.User{Issuer: id.Issuer, Subject: id.Subject}
	err := s.db.Where("issuer = ? AND subject = ?", id.Issuer, id.Subject).
		Assign(model.User{Email: clip(id.Email, 320), Name: clip(id.Name, 255), Role: role, LastLogin: time.Now().UTC()}).
		FirstOrCreate(&u).Error
	if err != nil {
		return "", model.Session{}, err
	}
	token, sess, err := s.Sessions.Create(u, s.Cfg.MapTeams(id.Groups), id.EmailVerified)
	if err != nil {
		return "", model.Session{}, err
	}
	if s.Cfg.Revalidate > 0 && id.RefreshToken == "" {
		s.senzaRefresh.Do(func() {
			logger.LogInfo("ATTENZIONE: l'identity provider non ha dato un refresh token: ruolo e team delle sessioni non si ricontrollano (OIDC_REVALIDATE) e valgono fino a SESSION_MAX. Aggiungi lo scope offline_access a OIDC_SCOPES (Entra, Okta, Auth0) o abilita i refresh token nel client")
		})
	}
	rt, it := s.cifra("refresh", sess.TokenHash, id.RefreshToken), s.cifra("id", sess.TokenHash, id.IDToken)
	if rt != "" || it != "" {
		if err := s.Sessions.SalvaToken(sess.ID, rt, it); err != nil {
			logger.LogErrorWithLine(err, "sessioni: salvataggio dei token dell'IdP")
		}
		sess.RefreshToken, sess.IDToken = rt, it
	}
	return token, sess, nil
}

// daRicontrollare dice se è ora di ricontrollare la sessione con l'IdP.
func (s *Service) daRicontrollare(sess model.Session) bool {
	if s.Cfg.Revalidate <= 0 || sess.RefreshToken == "" || s.cif == nil {
		return false
	}
	ultimo := sess.CreatedAt
	if sess.RevalidatedAt != nil {
		ultimo = *sess.RevalidatedAt
	}
	return s.now().Sub(ultimo) >= s.Cfg.Revalidate
}

// ricontrolla rinnova la sessione con l'IdP e ne aggiorna ruolo e team.
// Ritorna false se la sessione va chiusa: l'IdP ha rifiutato il rinnovo,
// l'utente non è più in un gruppo di checkmate, o la sua email non è più
// ammessa. Se l'IdP non risponde la sessione resta com'è, fino al prossimo
// giro: un IdP spento non deve far uscire tutti.
func (s *Service) ricontrolla(r *http.Request, sess *model.Session) bool {
	if !s.Sessions.Prenota(*sess) {
		// Un'altra richiesta (o istanza) lo sta facendo.
		return true
	}
	chiudi := func(motivo string) bool {
		logger.LogInfo(fmt.Sprintf("sessione SSO chiusa al ricontrollo per %s (%s): %s", sess.Email, sess.Subject, motivo))
		if _, err := s.Sessions.Chiudi(sess.ID); err != nil {
			logger.LogErrorWithLine(err, "sessioni: chiusura")
		}
		return false
	}
	refresh := s.decifra("refresh", sess.TokenHash, sess.RefreshToken)
	if refresh == "" {
		return chiudi("refresh token illeggibile (chiave dei segreti cambiata?)")
	}
	rin, err := s.Provider.Rinnova(r.Context(), refresh, sess.Subject)
	switch {
	case errors.Is(err, ErrRinnovoRifiutato):
		return chiudi("l'identity provider ha rifiutato il rinnovo")
	case err != nil:
		logger.LogErrorWithLine(err, "sessioni: ricontrollo con l'IdP, si riprova al prossimo giro")
		return true
	}
	if rin.EmailFound && !s.Cfg.EmailAllowed(rin.Email, rin.EmailVerified) {
		return chiudi("email non più ammessa")
	}
	if rin.EmailFound && (!strings.EqualFold(rin.Email, sess.Email) || !rin.EmailVerified) && sess.EmailVerified {
		if err := s.Sessions.EmailNonVerificata(sess.ID); err != nil {
			logger.LogErrorWithLine(err, "sessioni: email non più verificata")
		}
		sess.EmailVerified = false
	}
	role, teams := sess.Role, strings.Split(sess.Teams, ",")
	if sess.Teams == "" {
		teams = nil
	}
	if rin.GroupsFound {
		if role = s.Cfg.MapRole(rin.Groups); role == "" {
			return chiudi("non è più in nessun gruppo di checkmate")
		}
		teams = s.Cfg.MapTeams(rin.Groups)
	}
	rt, it := s.cifra("refresh", sess.TokenHash, rin.RefreshToken), s.cifra("id", sess.TokenHash, rin.IDToken)
	if err := s.Sessions.Aggiorna(sess.ID, role, teams, rt, it); err != nil {
		logger.LogErrorWithLine(err, "sessioni: aggiornamento dopo il ricontrollo")
		return true
	}
	if role != sess.Role || strings.Join(teams, ",") != sess.Teams {
		logger.LogInfo(fmt.Sprintf("sessione SSO di %s (%s): ruolo %s → %s, team %q → %q", sess.Email, sess.Subject, sess.Role, role, sess.Teams, strings.Join(teams, ",")))
		if err := s.db.Model(&model.User{}).Where("id = ?", sess.UserID).Update("role", role).Error; err != nil {
			logger.LogErrorWithLine(err, "utenti: aggiornamento del ruolo")
		}
	}
	sess.Role, sess.Teams = role, strings.Join(teams, ",")
	return true
}
