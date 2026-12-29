package auth

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go-va-continous-scanner/logger"

	"gorm.io/gorm"
)

// Errori del login che diventano un 403: l'utente si è autenticato, ma non
// ha accesso a checkmate.
var (
	ErrForbidden   = errors.New("accesso negato")
	ErrNoRole      = fmt.Errorf("%w: il tuo utente non appartiene a nessuno dei gruppi autorizzati per checkmate; chiedi all'amministratore di aggiungerti a uno dei gruppi admin, operator o viewer", ErrForbidden)
	ErrEmailDomain = fmt.Errorf("%w: il dominio della tua email non è fra quelli ammessi, o l'email non è verificata", ErrForbidden)
)

// Nomi dei cookie. Con il prefisso __Host- il browser li accetta solo se
// Secure, con Path=/ e senza Domain: un sottodominio non può sovrascriverli.
// In sviluppo (console in http su loopback) il browser non salverebbe un
// cookie Secure, quindi si usano i nomi senza prefisso.
const (
	sessionCookie = "checkmate_session"
	stateCookie   = "checkmate_oidc"
	hostPrefix    = "__Host-"
)

// Cifratore cifra i token dell'IdP salvati nelle sessioni: è
// settings.Cifratore, con la chiave dei segreti del server.
type Cifratore interface {
	Cifra(segreto, aad string) (string, error)
	Decifra(cifrato, aad string) (string, error)
}

// Service mette insieme login OIDC, utenti e sessioni.
type Service struct {
	Cfg      *Config
	Provider *Provider
	Sessions *Sessions
	db       *gorm.DB
	// cif, se non nil, cifra refresh token e ID token delle sessioni:
	// senza, non si salvano, e niente ricontrollo né logout presso l'IdP.
	cif Cifratore
	now func() time.Time
	// senzaRefresh avvisa una volta che l'IdP non dà refresh token.
	senzaRefresh sync.Once
}

// New crea il servizio. Non contatta l'IdP: vedi Provider.Discover.
func New(db *gorm.DB, cfg *Config) *Service {
	return &Service{
		Cfg:      cfg,
		Provider: NewProvider(cfg),
		Sessions: NewSessions(db, cfg.SessionIdle, cfg.SessionMax),
		db:       db,
		now:      time.Now,
	}
}

// ConCifratore abilita il salvataggio dei token dell'IdP nelle sessioni.
func (s *Service) ConCifratore(c Cifratore) *Service {
	s.cif = c
	s.Provider.sigillo = c
	return s
}

// aad lega un token cifrato alla sua sessione e al suo uso: copiato in
// un'altra riga o colonna non si decifra.
func aad(tipo, tokenHash string) string { return "checkmate-session:" + tipo + ":" + tokenHash }

func (s *Service) cifra(tipo, tokenHash, valore string) string {
	if s.cif == nil || valore == "" {
		return ""
	}
	out, err := s.cif.Cifra(valore, aad(tipo, tokenHash))
	if err != nil {
		logger.LogErrorWithLine(err, "sessioni: cifratura del token dell'IdP")
		return ""
	}
	return out
}

func (s *Service) decifra(tipo, tokenHash, valore string) string {
	if s.cif == nil || valore == "" {
		return ""
	}
	out, err := s.cif.Decifra(valore, aad(tipo, tokenHash))
	if err != nil {
		logger.LogErrorWithLine(err, "sessioni: token dell'IdP illeggibile")
		return ""
	}
	return out
}

// SessionCookieName è il nome del cookie di sessione.
func (s *Service) SessionCookieName() string {
	if s.Cfg.SecureCookies() {
		return hostPrefix + sessionCookie
	}
	return sessionCookie
}

// StateCookieName è il nome del cookie che lega lo state del login al browser.
func (s *Service) StateCookieName() string {
	if s.Cfg.SecureCookies() {
		return hostPrefix + stateCookie
	}
	return stateCookie
}

// Cookie costruisce un cookie con gli attributi comuni: HttpOnly,
// SameSite=Lax (il callback arriva con una navigazione dall'IdP, che con
// Strict non porterebbe il cookie dello state), Path=/. maxAge negativo lo
// cancella.
func (s *Service) Cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.Cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode,
	}
}
