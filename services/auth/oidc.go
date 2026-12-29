package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go-va-continous-scanner/plugins/netguard"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Errori del flusso di login. Quelli di ErrBadRequest dipendono dal browser
// (link vecchio, login aperto in un'altra scheda, tentativo di login CSRF);
// ErrProvider dall'identity provider o dalla rete.
var (
	ErrBadRequest = errors.New("richiesta di login non valida")
	ErrState      = fmt.Errorf("%w: state non corrispondente o scaduto, riprova l'accesso", ErrBadRequest)
	ErrNonce      = fmt.Errorf("%w: nonce dell'ID token non corrispondente", ErrBadRequest)
	ErrProvider   = errors.New("identity provider non raggiungibile o risposta non valida")
	// ErrRinnovoRifiutato: l'IdP ha rifiutato il refresh token (utente
	// disabilitato, sessione dell'IdP chiusa, token revocato).
	ErrRinnovoRifiutato = errors.New("l'identity provider ha rifiutato il rinnovo della sessione")
)

// Limiti dei login in corso: fra /auth/login e /auth/callback passano al
// massimo pendingTTL, e se ne tengono al più maxPending (una richiesta di
// /auth/login non autenticata non deve poter riempire la memoria).
const (
	pendingTTL = 10 * time.Minute
	maxPending = 10000
)

// Identity è l'utente come lo descrive l'identity provider.
type Identity struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	// RefreshToken e IDToken sono i token dell'IdP, per il ricontrollo
	// della sessione e il logout presso l'IdP. Non vanno nei log.
	RefreshToken string
	IDToken      string
}

type pendingLogin struct {
	nonce    string
	verifier string
	returnTo string
	created  time.Time
}

// Provider gestisce il dialogo con l'identity provider. La discovery avviene
// alla prima richiesta (o con Discover all'avvio) e il risultato resta in
// cache: se l'IdP non risponde all'avvio, il server parte lo stesso e il
// login riprova.
type Provider struct {
	cfg    *Config
	client *http.Client
	now    func() time.Time

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config

	pendMu  sync.Mutex
	pending map[string]pendingLogin

	// sigillo, se non nil, cifra il login in corso nel cookie dello state
	// invece di tenerlo in pending: niente memoria per login, e nessun
	// tetto che una raffica di /auth/login anonimi possa esaurire.
	sigillo Cifratore
	// usati sono gli state sigillati già consumati, per il loro TTL: uno
	// state vale una volta anche se il cookie è stato copiato. Pieno, si
	// smette di ricordare (il code dell'IdP vale comunque una volta sola),
	// ma non si rifiuta nessun login.
	usati map[string]time.Time
}

// aadStato lega il cookie cifrato al suo uso.
const aadStato = "checkmate-oidc-state"

// statoSigillato è il login in corso dentro il cookie.
type statoSigillato struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r"`
	Created  int64  `json:"t"`
}

// NewProvider prepara il client OIDC senza ancora contattare l'IdP. Il client
// HTTP (discovery, JWKS, token endpoint, userinfo) passa da netguard: gli
// endpoint di metadata dei cloud restano bloccati, mentre un IdP su rete
// interna o loopback resta raggiungibile (salvo NETGUARD_BLOCK_PRIVATE=1), così
// il comportamento funzionale dell'OIDC non cambia.
func NewProvider(cfg *Config) *Provider {
	return &Provider{
		cfg:     cfg,
		client:  &http.Client{Timeout: 15 * time.Second, Transport: netguard.Transport()},
		now:     time.Now,
		pending: map[string]pendingLogin{},
	}
}

func (p *Provider) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, p.client)
}

// Discover legge la configurazione dell'IdP (/.well-known/openid-configuration).
func (p *Provider) Discover() error {
	_, _, _, err := p.load()
	return err
}

func (p *Provider) load() (*oidc.Provider, *oidc.IDTokenVerifier, *oauth2.Config, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return p.provider, p.verifier, p.oauth, nil
	}
	// Il contesto del provider vive quanto il server: go-oidc lo usa anche
	// per scaricare le chiavi (JWKS) quando ruotano. Il tetto ai tempi lo dà
	// il timeout del client HTTP.
	prov, err := oidc.NewProvider(p.ctx(context.Background()), p.cfg.Issuer)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: discovery di %s: %v", ErrProvider, p.cfg.Issuer, err)
	}
	p.provider = prov
	p.verifier = prov.Verifier(&oidc.Config{ClientID: p.cfg.ClientID})
	p.oauth = &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		RedirectURL:  p.cfg.RedirectURL,
		Endpoint:     prov.Endpoint(),
		Scopes:       p.cfg.Scopes,
	}
	return p.provider, p.verifier, p.oauth, nil
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
