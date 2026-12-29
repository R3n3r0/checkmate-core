package report

import (
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// Limiti del contenuto.
const (
	// MaxEvidenceBytes è la lunghezza massima dell'evidence di un finding
	// nel report, in byte del JSON compatto.
	MaxEvidenceBytes = 2048
	// MaxTitleRunes è la lunghezza massima del titolo del report.
	MaxTitleRunes = 200
	// DefaultTitle è il titolo quando la richiesta non ne dà uno.
	DefaultTitle = "Report dei finding"
	// NoHostLabel è il gruppo dei finding il cui asset non è un host
	// ("workflow", una CVE).
	NoHostLabel = "—"
)

// hostLabel è il nome del gruppo di un host.
func hostLabel(h string) string {
	if h = oneLine(h); h != "" {
		return h
	}
	return NoHostLabel
}

// Report è il contenuto del documento, uguale per PDF e HTML.
type Report struct {
	Title       string
	GeneratedAt string
	Filters     []KV

	Total     int64
	Shown     int
	Truncated bool

	Severities []SeverityCount
	// AssetsTotal e AssetsShown contano gli host (la tabella raggruppa per
	// host), EndpointsTotal gli asset distinti.
	AssetsTotal      int64
	AssetsShown      int
	EndpointsTotal   int64
	NewLastWeek      int64
	ResolvedLastWeek int64

	Assets  []AssetRow
	Groups  []AssetGroup
	Sources []Source
}

// KV è una coppia etichetta-valore (i filtri della copertina).
type KV struct{ Label, Value string }

// SeverityCount è una riga del riepilogo per gravità.
type SeverityCount struct {
	Severity string
	Label    string
	N        int64
}

// AssetRow è una riga della tabella degli host: Asset è l'host, o NoHostLabel.
type AssetRow struct {
	Asset       string
	Count       int64
	Endpoints   int64
	MaxSeverity string
	MaxLabel    string
	HostMeta
}

// HostMeta sono i metadati dell'host (GET /api/assets) come li mostra il
// report: "—" dove mancano.
type HostMeta struct {
	Owner       string
	Tags        string
	Criticality string
}

// HasMeta dice se l'host ha almeno uno fra proprietario, tag e criticità.
func (o HostMeta) HasMeta() bool {
	return o.Owner != NoHostLabel || o.Tags != NoHostLabel || o.Criticality != NoHostLabel
}

// AssetGroup sono i finding di un host, dal più grave: Asset è l'host, o
// NoHostLabel; l'asset di ogni finding sta in Item.Asset.
type AssetGroup struct {
	Asset    string
	Findings []Item
	HostMeta
}

// Item è un finding come lo mostra il report.
type Item struct {
	ID            uint
	Asset         string
	Severity      string
	SeverityLabel string
	Status        string
	Title         string
	Kind          string
	Key           string
	Port          string
	FirstSeen     string
	LastSeen      string
	Detail        string
	References    []string
	Evidence      string
	// EvidenceTruncated dice se l'evidence è stata tagliata a MaxEvidenceBytes.
	EvidenceTruncated bool
	// Triage è la decisione sul finding in una riga ("Rischio accettato fino
	// al 2027-01-10 · motivo · assegnato a …"), vuota se non ce n'è.
	Triage string
}

// Source è una riga della metodologia: un plugin dentro un workflow.
type Source struct {
	Workflow string
	Node     string
	Plugin   string
	Findings int64
}

// severityLabel sono i nomi delle gravità come li legge il destinatario.
var severityLabel = map[string]string{
	string(plugincontract.SeverityCritical): "Critica",
	string(plugincontract.SeverityHigh):     "Alta",
	string(plugincontract.SeverityMedium):   "Media",
	string(plugincontract.SeverityLow):      "Bassa",
	string(plugincontract.SeverityInfo):     "Informativa",
}

// criticalityLabel sono i nomi delle criticità di un host.
var criticalityLabel = map[string]string{
	model.CriticalityCritical: "Critica",
	model.CriticalityHigh:     "Alta",
	model.CriticalityMedium:   "Media",
	model.CriticalityLow:      "Bassa",
}

// CriticalityLabel ritorna il nome italiano di una criticità, "—" se vuota.
func CriticalityLabel(c string) string {
	if c == "" {
		return NoHostLabel
	}
	if l, ok := criticalityLabel[c]; ok {
		return l
	}
	return oneLine(c)
}

// ownerOf compone i metadati dell'host come li mostra il report.
func ownerOf(owner string, tags []string, criticality string) HostMeta {
	o := HostMeta{Owner: oneLine(owner), Tags: oneLine(strings.Join(tags, ", ")), Criticality: CriticalityLabel(criticality)}
	if o.Owner == "" {
		o.Owner = NoHostLabel
	}
	if o.Tags == "" {
		o.Tags = NoHostLabel
	}
	return o
}

// SeverityLabel ritorna il nome italiano di una gravità.
func SeverityLabel(s string) string {
	if l, ok := severityLabel[s]; ok {
		return l
	}
	return s
}
