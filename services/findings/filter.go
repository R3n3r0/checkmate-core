package findings

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/runctx"
)

// Limiti delle liste.
const (
	DefaultPageSize    = 50
	MaxPageSize        = 500
	DefaultEventsLimit = 100
	MaxEventsLimit     = 1000
	MaxExportRows      = 50000
)

// ErrInvalidFilter segnala un parametro di query non valido: il controller
// risponde 400 con il messaggio, che non contiene dati del database.
var ErrInvalidFilter = errors.New("filtro non valido")

// Filter sono i filtri della lista e dell'export dei finding.
type Filter struct {
	// Status è open, resolved o vuoto per tutti.
	Status      model.FindingStatus
	MinSeverity plugincontract.Severity
	Asset       string
	// Host è l'host esatto (vedi HostOf); NoHost seleziona i finding senza
	// host, vuoto non filtra.
	Host       string
	Kind       string
	WorkflowID uint
	Search     string
	// Overdue seleziona i soli finding aperti oltre la scadenza della
	// politica SLA (vedi SLA).
	Overdue bool
	// Tag, Owner e Criticality filtrano sui metadati dell'host
	// (model.AssetMeta): un tag esatto, il proprietario esatto, la
	// criticità minima. NoValue in Owner o Criticality seleziona gli host
	// che non li hanno (compresi i finding senza host); vuoto non filtra.
	Tag         string
	Owner       string
	Criticality string
	// Triage è uno stato di triage (lo stato effettivo: un rischio
	// accettato scaduto vale none), TriageActive o TriageSuppressed; vuoto
	// non filtra. Assignee è l'assegnatario esatto, NoValue per i finding
	// senza. ExpiresWithin > 0 tiene i rischi accettati che scadono entro
	// tanti giorni.
	Triage        string
	Assignee      string
	ExpiresWithin int
	// WorkflowIDs e Hosts restringono a più workflow o host insieme (il
	// nodo findings-report): si sommano a WorkflowID e Host, vuoti non
	// filtrano. Non hanno un parametro di query.
	WorkflowIDs []uint
	Hosts       []string
	// RisoltiDal, con Status open, aggiunge i finding risolti da quell'istante
	// in poi (resolved_at >= RisoltiDal): il report "aperti più i risolti
	// degli ultimi N giorni". Con un altro Status non conta.
	RisoltiDal *time.Time
	// RunID tiene i soli finding che quel run ha trovato (parametro run_id):
	// RisolviRun lo traduce nel workflow e nelle impronte (Fingerprints).
	// Un RunID non risolto non trova niente.
	RunID        uint
	Fingerprints []string
	// Accesso, se non nil, tiene i soli finding dei workflow che l'accesso
	// vede (services/accesso): il perimetro di chi lavora per team. Nil non
	// limita (nodi built-in, export interni).
	Accesso    *accesso.Accesso
	Page, Size int
}

// AccessoDelRun è il perimetro da mettere in Filter.Accesso per un nodo
// built-in che legge i finding dentro un run: nil (tutto) per un workflow
// comune o fuori da un run, il team del workflow altrimenti.
func AccessoDelRun(ctx context.Context) *accesso.Accesso {
	if p := runctx.PerimetroDi(ctx); !p.Tutto {
		return &p
	}
	return nil
}

// ParseFilter legge i filtri dai parametri di query. get è c.Query.
func ParseFilter(get func(string) string) (Filter, error) {
	f := Filter{Page: 1, Size: DefaultPageSize}
	switch s := get("status"); s {
	case "", string(model.FindingOpen):
		f.Status = model.FindingOpen
	case string(model.FindingResolved):
		f.Status = model.FindingResolved
	case "all":
		f.Status = ""
	default:
		return f, fmt.Errorf("%w: status deve essere open, resolved o all", ErrInvalidFilter)
	}
	if s := get("severity"); s != "" {
		sev := plugincontract.Severity(strings.ToLower(s))
		if !sev.Valid() {
			return f, fmt.Errorf("%w: severity deve essere info, low, medium, high o critical", ErrInvalidFilter)
		}
		f.MinSeverity = sev
	}
	f.Asset = strings.TrimSpace(get("asset"))
	f.Host = strings.TrimSpace(get("host"))
	f.Kind = strings.TrimSpace(get("kind"))
	f.Search = strings.TrimSpace(get("search"))
	switch strings.ToLower(get("overdue")) {
	case "", "false", "0":
	case "true", "1":
		f.Overdue = true
	default:
		return f, fmt.Errorf("%w: overdue deve essere true o false", ErrInvalidFilter)
	}
	if err := parseAssetFilters(&f, get); err != nil {
		return f, err
	}
	if err := parseTriageFilters(&f, get); err != nil {
		return f, err
	}
	var err error
	if f.WorkflowID, err = parseUint(get("workflow_id"), "workflow_id"); err != nil {
		return f, err
	}
	if f.RunID, err = parseUint(get("run_id"), "run_id"); err != nil {
		return f, err
	}
	if f.Page, err = parseInt(get("page"), "page", 1); err != nil {
		return f, err
	}
	if f.Size, err = parseInt(get("size"), "size", DefaultPageSize); err != nil {
		return f, err
	}
	f.Size = min(max(f.Size, 1), MaxPageSize)
	f.Page = max(f.Page, 1)
	return f, nil
}

func parseUint(s, name string) (uint, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %s deve essere un intero positivo", ErrInvalidFilter, name)
	}
	return uint(n), nil
}

func parseInt(s, name string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%w: %s deve essere un intero", ErrInvalidFilter, name)
	}
	return n, nil
}

// likeEscape prepara un termine di ricerca per LIKE ... ESCAPE '!': senza, un
// "%" o un "_" digitati dall'utente diventerebbero caratteri jolly.
func likeEscape(s string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return "%" + strings.ToLower(r.Replace(s)) + "%"
}
