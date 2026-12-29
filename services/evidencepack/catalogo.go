package evidencepack

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
)

// controlli.json è il catalogo dei controlli per framework: identificativi
// (gli stessi di compliance-map) e titoli brevi scritti qui, in italiano,
// nessun testo delle norme. "evidence" dice da dove viene lo stato del
// controllo: dai finding compliance (vuoto), dai run del periodo (runs) o
// dall'aderenza SLA (sla).
//
//go:embed controlli.json
var catalogoJSON []byte

// Fonte dell'evidenza di un controllo.
const (
	evidenzaFinding = ""
	evidenzaRun     = "runs"
	evidenzaSLA     = "sla"
)

type voceControllo struct {
	ID       string `json:"id"`
	Titolo   string `json:"title"`
	Evidenza string `json:"evidence,omitempty"`
}

type frameworkCatalogo struct {
	Name     string          `json:"name"`
	Controls []voceControllo `json:"controls"`
}

type catalogoControlli struct {
	Frameworks map[string]frameworkCatalogo `json:"frameworks"`
}

var (
	catalogoUna sync.Once
	catalogoVal catalogoControlli
	catalogoErr error
)

func catalogo() (catalogoControlli, error) {
	catalogoUna.Do(func() {
		if err := json.Unmarshal(catalogoJSON, &catalogoVal); err != nil {
			catalogoErr = fmt.Errorf("controlli.json non valido: %w", err)
		}
	})
	return catalogoVal, catalogoErr
}

// Kind derivati: riassumono altri finding e non entrano nell'aderenza SLA
// (contarli raddoppierebbe i conteggi). Sono quelli di findingkit.Derivato.
func kindDerivato(k string) bool { return findingkit.Derivato(k) }

const kindCompliance = "compliance"

// maxScansione è il tetto dei finding letti per i conteggi: oltre, i
// totali sono parziali e il pacchetto lo dice.
const maxScansione = findings.MaxExportRows
