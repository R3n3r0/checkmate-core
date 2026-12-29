package evidencepack

import (
	"encoding/base64"
)

// FormatoManifest identifica la forma di manifest.json: chi verifica un
// pacchetto sa cosa aspettarsi.
const FormatoManifest = "checkmate-evidence-pack/1"

// Nomi dei file del pacchetto, nell'ordine in cui stanno nello ZIP.
const (
	fileLeggimi   = "LEGGIMI.txt"
	fileSintesi   = "sintesi.pdf"
	fileControlli = "controlli.csv"
	fileAperti    = "finding-aperti.csv"
	fileRisolti   = "storico-risolti.csv"
	fileAccettati = "rischi-accettati.csv"
	fileSLA       = "aderenza-sla.csv"
	fileRun       = "run.csv"
	fileCopertura = "copertura.csv"
	fileManifest  = "manifest.json"
	fileFirma     = "manifest.sig"
)

// voceFile è un file del manifest.
type voceFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// manifestPacchetto è manifest.json.
type manifestPacchetto struct {
	Format      string     `json:"format"`
	Title       string     `json:"title"`
	Framework   string     `json:"framework"`
	FrameworkID string     `json:"framework_id"`
	GeneratedAt string     `json:"generated_at"`
	PeriodFrom  string     `json:"period_from"`
	PeriodTo    string     `json:"period_to"`
	Scope       scopeJSON  `json:"scope"`
	Files       []voceFile `json:"files"`
	Signature   firmaJSON  `json:"signature"`
	Disclaimer  string     `json:"disclaimer"`
}

type scopeJSON struct {
	WorkflowIDs []uint `json:"workflow_ids"`
	Tag         string `json:"tag"`
}

type firmaJSON struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	File      string `json:"file"`
}

// avvertenza accompagna ogni pacchetto: la scheda lo chiede, e chi riceve
// lo ZIP inoltrato non ha letto la documentazione.
const avvertenza = "Supporto all'audit, non una certificazione: lo stato dei controlli viene da una mappatura indicativa dei finding dello scanner e dai suoi run, e va verificato da chi conosce il perimetro."

// pacchetto è lo ZIP composto.
type pacchetto struct {
	nome        string
	zip         []byte
	file        []voceFile
	manifestSHA string
	keyID       string
}

func (p *pacchetto) allegato() map[string]any {
	return map[string]any{
		"filename":     p.nome,
		"content_type": "application/zip",
		"base64":       base64.StdEncoding.EncodeToString(p.zip),
		"size":         len(p.zip),
	}
}
