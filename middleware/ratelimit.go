package middleware

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// Rate limiting per principal sugli endpoint che avviano esecuzioni (i run del
// flow, i giri sugli asset, la ripresa, l'esecuzione singola di un plugin) e
// sulla prova della connessione LLM. Senza, un principal può avviare
// esecuzioni illimitate: amplificatore di DoS e port-scan, saturazione
// dell'host, costo del modello.
//
// Il contatore è un token bucket in memoria per principal (per API_TOKEN e
// ADMIN_TOKEN il ruolo; per un token API la sua chiave; per una sessione SSO
// la persona; senza credenziali l'indirizzo del client). Si ricarica nel
// tempo a PerMinuto gettoni al minuto, fino a Burst. Oltre la soglia la
// richiesta riceve 429 con Retry-After.

// secchiello è il token bucket di un singolo principal.
type secchiello struct {
	gettoni float64   // gettoni disponibili ora
	ultimo  time.Time // istante dell'ultima ricarica
}

// limitatorePrincipale tiene un token bucket per principal. È sicuro per l'uso
// concorrente. L'orologio è iniettabile per i test (reset nel tempo senza
// attese reali).
type limitatorePrincipale struct {
	mu            sync.Mutex
	secchi        map[string]*secchiello
	rate          float64 // gettoni al secondo
	burst         float64
	adesso        func() time.Time
	ultimaPulizia time.Time
}

// intervalloPulizia è ogni quanto si tolgono dai secchi i principal inattivi
// con il secchiello ormai pieno: ricrearli da capo dà un secchiello pieno, lo
// stesso stato, quindi dimenticarli non cambia nulla e tiene la mappa limitata.
const intervalloPulizia = 10 * time.Minute

func nuovoLimitatore(perMinuto, burst int, orologio func() time.Time) *limitatorePrincipale {
	if orologio == nil {
		orologio = time.Now
	}
	return &limitatorePrincipale{
		secchi:        map[string]*secchiello{},
		rate:          float64(perMinuto) / 60.0,
		burst:         float64(burst),
		adesso:        orologio,
		ultimaPulizia: orologio(),
	}
}

// consenti toglie un gettone al secchiello del principal se ce n'è almeno uno.
// Ritorna false e il tempo da aspettare per il prossimo gettone quando il
// secchiello è vuoto.
func (l *limitatorePrincipale) consenti(chiave string) (bool, time.Duration) {
	ora := l.adesso()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.pulisci(ora)

	s := l.secchi[chiave]
	if s == nil {
		s = &secchiello{gettoni: l.burst, ultimo: ora}
		l.secchi[chiave] = s
	} else {
		// Ricarica proporzionale al tempo trascorso, fino al tetto del burst.
		if trascorso := ora.Sub(s.ultimo).Seconds(); trascorso > 0 {
			s.gettoni = math.Min(l.burst, s.gettoni+trascorso*l.rate)
			s.ultimo = ora
		}
	}

	if s.gettoni >= 1 {
		s.gettoni--
		return true, 0
	}
	// Quanto manca a riavere un gettone intero.
	mancano := 1 - s.gettoni
	attesa := time.Duration(mancano / l.rate * float64(time.Second))
	return false, attesa
}

// pulisci toglie i secchi pieni e inattivi. Va chiamata con il lock preso.
func (l *limitatorePrincipale) pulisci(ora time.Time) {
	if ora.Sub(l.ultimaPulizia) < intervalloPulizia {
		return
	}
	l.ultimaPulizia = ora
	for k, s := range l.secchi {
		trascorso := ora.Sub(s.ultimo).Seconds()
		pieno := s.gettoni+trascorso*l.rate >= l.burst
		if pieno && ora.Sub(s.ultimo) >= intervalloPulizia {
			delete(l.secchi, k)
		}
	}
}

// RateLimitConfig configura RateLimit.
type RateLimitConfig struct {
	// PerMinuto sono i gettoni ricaricati al minuto per principal. 0 (o meno)
	// disattiva il rate limiting: utile ai test di integrazione.
	PerMinuto int
	// Burst è la capacità del secchiello: quante richieste di fila sono
	// ammesse a secchiello pieno. <= 0 vale PerMinuto.
	Burst int
	// Applica dice quali richieste limitare (metodo e percorso). nil = tutte.
	Applica func(method, path string) bool
	// Orologio dà l'ora dei secchi; nil = time.Now. Lo iniettano i test.
	Orologio func() time.Time
}

// RateLimit ritorna il middleware del rate limiting per principal. Con
// PerMinuto <= 0 è un passante: nessun secchiello, nessun costo. Va registrato
// dopo Guard, che associa il Principal alla richiesta.
func RateLimit(cfg RateLimitConfig) gin.HandlerFunc {
	if cfg.PerMinuto <= 0 {
		return func(c *gin.Context) { c.Next() }
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = cfg.PerMinuto
	}
	lim := nuovoLimitatore(cfg.PerMinuto, burst, cfg.Orologio)
	applica := cfg.Applica
	return func(c *gin.Context) {
		if applica != nil && !applica(c.Request.Method, c.Request.URL.Path) {
			c.Next()
			return
		}
		ok, attesa := lim.consenti(ChiavePrincipale(c))
		if !ok {
			secondi := int(math.Ceil(attesa.Seconds()))
			if secondi < 1 {
				secondi = 1
			}
			c.Header("Retry-After", strconv.Itoa(secondi))
			abort(c, http.StatusTooManyRequests, "troppe esecuzioni avviate: riprova fra qualche istante")
			return
		}
		c.Next()
	}
}

// ChiavePrincipale identifica chi conta ai fini del rate limiting: un token
// API per la sua chiave, una sessione SSO per la persona, i token statici per
// il ruolo, e chi non ha credenziali (accesso loopback senza autenticazione)
// per l'indirizzo del client.
func ChiavePrincipale(c *gin.Context) string {
	p, ok := PrincipalOf(c)
	if ok {
		switch p.Auth {
		case AuthAPIKey:
			return "apikey:" + strconv.FormatUint(uint64(p.KeyID), 10)
		case AuthOIDC:
			if p.Subject != "" {
				return "oidc:" + p.Subject
			}
			if p.Email != "" {
				return "oidc:" + p.Email
			}
		case AuthToken:
			return "token:" + p.Role
		}
	}
	return "ip:" + c.ClientIP()
}

// AvviaEsecuzione sono le richieste che avviano un'esecuzione o chiamano il
// modello per prova, e quindi passano dal rate limiting: l'esecuzione singola
// di un plugin, il lancio di un workflow, il giro sugli asset, la ripresa di un
// run e la prova della connessione LLM. Tutte POST.
func AvviaEsecuzione(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	switch {
	case path == "/api/plugins/execute":
		return true
	case path == "/api/settings/llm/test":
		return true
	case strings.HasPrefix(path, "/api/workflows/") && strings.HasSuffix(path, "/run"):
		return true
	case strings.HasPrefix(path, "/api/workflows/") && strings.HasSuffix(path, "/run-assets"):
		return true
	case strings.HasPrefix(path, "/api/runs/") && strings.HasSuffix(path, "/resume"):
		return true
	}
	return false
}
