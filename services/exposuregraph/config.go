package exposuregraph

// La config del nodo e la sua forma validata.

import (
	"net/netip"
	"regexp"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Zona è un segmento di rete piatto della config.
type Zona struct {
	Name  string   `json:"name"`
	CIDRs []string `json:"cidrs"`
}

// Config è la config del nodo.
type Config struct {
	Source              string                  `json:"source"`
	WorkflowIDs         []uint                  `json:"workflow_ids"`
	MaxDepth            int                     `json:"max_depth"`
	MaxPaths            int                     `json:"max_paths"`
	MaxFindings         int                     `json:"max_findings"`
	PivotSeverity       string                  `json:"pivot_severity"`
	EntryKinds          []string                `json:"entry_kinds"`
	EntryTags           []string                `json:"entry_tags"`
	EntryHosts          []string                `json:"entry_hosts"`
	PublicIPsAreEntries *bool                   `json:"public_ips_are_entries"`
	TargetCriticality   string                  `json:"target_criticality"`
	TargetTags          []string                `json:"target_tags"`
	TargetHosts         []string                `json:"target_hosts"`
	TargetKinds         []string                `json:"target_kinds"`
	Zones               findingkit.Elenco[Zona] `json:"zones"`
	ExpectedInputs      int                     `json:"expected_inputs"`
	TimeoutSeconds      int                     `json:"timeout_seconds"`
}

// Sorgenti ammesse.
const (
	SorgenteEntrambe = "both"
	SorgenteStorico  = "history"
	SorgenteRun      = "run"
)

// Default delle liste: i kind che dicono che un host si vede dall'internet,
// il tag degli host esposti e quello dei crown jewel.
var (
	DefaultEntryKinds = []string{"internet-exposure", "shadow-asset", "edge-exposure", "cloud-exposure"}
	DefaultEntryTags  = []string{"internet-facing"}
	DefaultTargetTags = []string{"crown-jewel"}
)

// impostazioni è la config validata, con i default applicati.
type impostazioni struct {
	storico, run  bool
	workflow      []uint
	profondita    int
	maxPercorsi   int
	maxFinding    int
	sogliaPivot   plugincontract.Severity
	kindEntry     map[string]bool
	tagEntry      map[string]bool
	hostEntry     map[string]bool
	ipPubblici    bool
	critBersaglio int // rango di model.CriticalityRankOf; 0 = nessuno
	tagBersaglio  map[string]bool
	hostBersaglio map[string]bool
	tipiBersaglio map[string]bool
	zone          []zona
	attesi        int
	timeout       time.Duration
}

type zona struct {
	nome     string
	prefissi []netip.Prefix
}

var (
	kebab    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	nomeZona = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)
