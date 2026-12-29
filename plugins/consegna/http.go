package consegna

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// --- client HTTP --------------------------------------------------------------

// ErrRedirect segnala una risposta 3xx: le API di destinazione non ne
// mandano, e seguirla porterebbe l'header di autenticazione altrove.
var ErrRedirect = errors.New("redirect non seguito")

// Client ritorna un client HTTP che passa da netguard, con la TLS indicata
// e senza redirect: un 3xx resta una risposta, e Chiamata lo tratta come
// errore.
func Client(t OpzioniTLS) (*http.Client, error) {
	cfgTLS, err := ConfigTLS(t)
	if err != nil {
		return nil, err
	}
	tr := netguard.Transport()
	tr.TLSClientConfig = cfgTLS
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// Attese dei ritentativi: variabili perche' i test le accorciano.
var (
	AttesaBase    = 500 * time.Millisecond
	AttesaMassima = 10 * time.Second
	// RetryAfterMassimo limita quanto si rispetta un Retry-After: un server
	// che chiede un'ora non deve tenere fermo il nodo.
	RetryAfterMassimo = 30 * time.Second
)

// MaxTentativi e' il tetto ai tentativi di una chiamata.
const MaxTentativi = 6

// Chiamata descrive come eseguire una richiesta HTTP.
type Chiamata struct {
	Client *http.Client
	// Tentativi totali (almeno 1, al massimo MaxTentativi).
	Tentativi int
	// MaxCorpo e' il massimo di byte letti dalla risposta: oltre, errore.
	MaxCorpo int64
	// Idempotente permette di ritentare anche dopo un errore di rete o un
	// 5xx qualunque. Per una creazione (un ticket) si ritenta solo su 429 e
	// 503 e sugli errori di connessione, dove la richiesta di sicuro non e'
	// stata elaborata: un doppione e' peggio di un ritardo.
	Idempotente bool
	// Segreti da togliere dagli errori.
	Segreti []string
}

// Risposta e' l'esito di una chiamata.
type Risposta struct {
	Status    int
	Header    http.Header
	Corpo     []byte
	Tentativi int
}

// OK dice se lo status e' 2xx.
func (r Risposta) OK() bool { return r.Status >= 200 && r.Status < 300 }

// Esegui manda la richiesta costruita da nuova (una nuova a ogni tentativo,
// perche' il corpo si consuma) e ritenta con backoff esponenziale sui 429 e
// sui 5xx, nei limiti di Tentativi e della scadenza del contesto. Lo status
// finale, anche di errore, lo valuta chi chiama; l'errore e' solo per cio'
// che impedisce di avere una risposta.
func (c Chiamata) Esegui(ctx context.Context, nuova func(context.Context) (*http.Request, error)) (Risposta, error) {
	tentativi := c.Tentativi
	if tentativi < 1 {
		tentativi = 1
	}
	if tentativi > MaxTentativi {
		tentativi = MaxTentativi
	}
	max := c.MaxCorpo
	if max <= 0 {
		max = 1 << 20
	}
	var ultima Risposta
	var ultimoErr error
	for i := 0; i < tentativi; i++ {
		if i > 0 {
			attesa := Attesa(i, ultima.Header)
			if !aspetta(ctx, attesa) {
				break
			}
		}
		req, err := nuova(ctx)
		if err != nil {
			return Risposta{}, fmt.Errorf("richiesta non valida: %s", Oscura(netguard.SenzaURL(err).Error(), c.Segreti...))
		}
		resp, err := c.Client.Do(req)
		if err != nil {
			ultimoErr = &erroreOscurato{msg: Oscura(netguard.SenzaURL(err).Error(), c.Segreti...), causa: errorePerIs(err)}
			if ctx.Err() != nil || errors.Is(err, netguard.ErrBloccato) {
				return Risposta{}, ultimoErr
			}
			if c.Idempotente || erroreDiConnessione(err) {
				ultima = Risposta{}
				continue
			}
			return Risposta{}, ultimoErr
		}
		corpo, errLettura := io.ReadAll(io.LimitReader(resp.Body, max+1))
		resp.Body.Close()
		ultima = Risposta{Status: resp.StatusCode, Header: resp.Header, Tentativi: i + 1}
		ultimoErr = nil
		if errLettura != nil {
			ultimoErr = fmt.Errorf("lettura della risposta: %s", Oscura(errLettura.Error(), c.Segreti...))
			if c.Idempotente {
				continue
			}
			return Risposta{}, ultimoErr
		}
		if int64(len(corpo)) > max {
			return Risposta{}, fmt.Errorf("risposta oltre %d byte (status %d)", max, resp.StatusCode)
		}
		ultima.Corpo = corpo
		if !daRitentare(resp.StatusCode, c.Idempotente) {
			return ultima, nil
		}
	}
	if ultimoErr != nil {
		return Risposta{}, ultimoErr
	}
	if ultima.Status == 0 {
		if err := ctx.Err(); err != nil {
			return Risposta{}, fmt.Errorf("tempo scaduto: %w", err)
		}
		return Risposta{}, fmt.Errorf("nessuna risposta")
	}
	return ultima, nil
}

// ErroreStatus descrive una risposta non riuscita, con un estratto del corpo
// ripulito e senza segreti. op dice cosa si stava facendo.
func ErroreStatus(op string, r Risposta, segreti ...string) error {
	if r.Status >= 300 && r.Status < 400 {
		return fmt.Errorf("%s: il server ha risposto %d: %w (controlla la URL di base)", op, r.Status, ErrRedirect)
	}
	if e := Estratto(r.Corpo, segreti...); e != "" {
		return fmt.Errorf("%s: il server ha risposto %d: %s", op, r.Status, e)
	}
	return fmt.Errorf("%s: il server ha risposto %d", op, r.Status)
}
