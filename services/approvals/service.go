// Package approvals implementa le richieste di approvazione e il nodo
// approval-gate@builtin: un run si ferma su un nodo (stato WAITING, vedi
// services/flow/attesa.go) finché una persona approva o rifiuta, e poi
// prosegue da dove si era fermato, anche dopo un riavvio del server.
//
// Le regole:
//
//   - il nodo apre una richiesta (model.Approval) legata al run e al nodo, e
//     restituisce all'engine un errore Attesa: il run finisce WAITING con la
//     richiesta in uscita su pending, che notify può mandare su Slack, Teams
//     o email con i link (alla console, o firmati: token.go);
//   - si decide dalla console (POST /api/approvals/:id/decision, con il
//     ruolo minimo della richiesta e, se c'è, l'elenco delle email SSO
//     ammesse) o con un link firmato (POST /api/approval-links/decide, senza
//     login, solo se il nodo li ha chiesti). La decisione vale una volta: la
//     richiesta passa da pending a deciso con un UPDATE condizionato;
//   - deciso, il run prosegue (flow.Service.Prosegui): il nodo si riesegue,
//     trova la decisione ed emette su approved o rejected, più decision;
//   - una richiesta non decisa scade dopo timeout_hours: il controllo
//     periodico (Avvia) la chiude come expired e il run prosegue come dice
//     on_timeout (rifiuto, o nodo fallito). Lo stesso controllo, all'avvio,
//     fa proseguire i run la cui decisione era arrivata prima di un riavvio;
//   - chi ha deciso, come, quando e con quale commento resta nella
//     richiesta; la richiesta HTTP resta anche nell'audit log.
//
// Le stesse richieste le apre anche la policy, per un nodo su cui una
// regola con esito "approvazione" si applica (policy.go): senza link
// firmati, legate a run, nodo, giro e impronta, e mai decidibili da chi ha
// lanciato il run.
package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/notifier"
)

// EnvPublicURL è la variabile con l'indirizzo pubblico della console, con
// cui si compongono i link delle notifiche: https://checkmate.example.com.
const EnvPublicURL = "CHECKMATE_PUBLIC_URL"

// ScopoChiave è lo scopo della chiave derivata che firma i link.
const ScopoChiave = "approval-links"

// maxCommento è la lunghezza massima del commento di una decisione.
const maxCommento = 1000

// Modi in cui una richiesta è stata decisa (Approval.DecidedVia).
const (
	ViaConsole  = "console"
	ViaLink     = "link"
	ViaScadenza = "timeout"
)

// Servizio decide le richieste e fa proseguire i run.
type Servizio struct {
	Store *Store
	// chiave dà la chiave dei link firmati (settings.Cifratore.ChiaveDerivata);
	// nil = link firmati non disponibili.
	chiave func() ([]byte, error)
	// BaseURL è l'indirizzo pubblico della console (EnvPublicURL), senza
	// "/" finale; vuoto = link relativi e niente link firmati.
	BaseURL string
	// Prosegui fa proseguire un run WAITING (flow.Service.Prosegui);
	// InAttesa elenca i run WAITING. Vanno impostati all'avvio.
	Prosegui func(ctx context.Context, runID uint) error
	InAttesa func() ([]uint, error)
	// Notifica manda fuori dal sistema le notifiche delle richieste aperte
	// dalla policy (services/notifier): all'apertura e, se acceso, come
	// promemoria prima della scadenza. nil = nessuna notifica (no-op). Un
	// errore di notifica non blocca mai l'apertura di una richiesta né la
	// prosecuzione di un run: il notifier lo registra da sé.
	Notifica notifier.Notificatore

	inCorso sync.Map // runID -> struct{}: prosecuzioni in corso
	now     func() time.Time
}

// NuovoServizio crea il servizio. chiave può essere nil.
func NuovoServizio(store *Store, chiave func() ([]byte, error)) *Servizio {
	return &Servizio{Store: store, chiave: chiave, now: func() time.Time { return time.Now().UTC() }}
}

// firma prepara la firma dei link.
func (s *Servizio) firma() (Firma, error) {
	if s.chiave == nil {
		return Firma{}, errors.New("chiave di firma dei link non configurata")
	}
	k, err := s.chiave()
	if err != nil {
		return Firma{}, err
	}
	return Firma{Chiave: k}, nil
}

// BaseURLDaEnv legge e valida EnvPublicURL: http o https, con host, senza
// query né frammento. http solo per un host di loopback: altrove un link
// firmato viaggerebbe in chiaro. Vuoto se la variabile non c'è.
func BaseURLDaEnv(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s non valido: usa https://host[:porta][/percorso]", EnvPublicURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		ip := net.ParseIP(h)
		if h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("%s in http:// è ammesso solo su loopback: i link di approvazione viaggerebbero in chiaro", EnvPublicURL)
		}
	default:
		return "", fmt.Errorf("%s: schema %q non ammesso (https)", EnvPublicURL, u.Scheme)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// approvatori decodifica l'elenco delle email ammesse.
func approvatori(a *model.Approval) []string {
	if a.Approvers == "" {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(a.Approvers), &out)
	return out
}

// Approvatori espone l'elenco delle email ammesse di una richiesta.
func Approvatori(a *model.Approval) []string { return approvatori(a) }
