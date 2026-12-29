package dto

import (
	"time"

	"go-va-continous-scanner/model"
)

// AssetSummary è una riga della classifica degli host nel riepilogo e nel
// report. Il nome è rimasto quello di quando si raggruppava per asset: Asset
// ora è l'host (vuoto per i finding senza host) ed Endpoints quanti asset
// distinti ci sono sotto.
type AssetSummary struct {
	Asset       string `json:"asset"`
	Open        int64  `json:"open"`
	MaxSeverity string `json:"max_severity"`
	Endpoints   int64  `json:"endpoints"`
	// Metadati dell'host, vuoti se non ne ha.
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	Criticality string   `json:"criticality"`
}

// HostSummary è una riga di GET /api/findings/hosts: i finding di un host.
type HostSummary struct {
	// Host vuoto raccoglie i finding il cui asset non è un host.
	Host        string           `json:"host"`
	Open        int64            `json:"open"`
	MaxSeverity string           `json:"max_severity"`
	BySeverity  map[string]int64 `json:"by_severity"`
	// Endpoints sono gli asset distinti dell'host, in ordine alfabetico, al
	// massimo findings.MaxHostEndpoints; EndpointsTotal li conta tutti.
	Endpoints      []string  `json:"endpoints"`
	EndpointsTotal int64     `json:"endpoints_total"`
	LastSeen       time.Time `json:"last_seen"`
	// AssetID è l'ID dei metadati dell'host (/api/assets/{id}), 0 se non ne
	// ha; Owner, Tags e Criticality sono quei metadati.
	AssetID     uint     `json:"asset_id"`
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	Criticality string   `json:"criticality"`
	// ByTriage conta i finding del gruppo per stato di triage: tutti gli
	// stati presenti, anche a zero.
	ByTriage map[string]int64 `json:"by_triage"`
}

// HostPage è una pagina di GET /api/findings/hosts.
type HostPage struct {
	Items []HostSummary `json:"items"`
	Total int64         `json:"total"`
}

// RecentRun è una riga dei run recenti nel riepilogo.
type RecentRun struct {
	RunID        uint            `json:"run_id"`
	WorkflowID   uint            `json:"workflow_id"`
	WorkflowName string          `json:"workflow_name"`
	Status       model.RunStatus `json:"status"`
	CreatedAt    time.Time       `json:"created_at"`
}

// DashboardSummary è il riepilogo per la pagina iniziale della console.
type DashboardSummary struct {
	// OpenBySeverity e OpenTotal contano i finding aperti attivi: senza i
	// rischi accettati e i falsi positivi, che hanno i loro contatori.
	OpenBySeverity map[string]int64 `json:"open_by_severity"`
	OpenTotal      int64            `json:"open_total"`
	// AcceptedTotal e FalsePositiveTotal contano i finding aperti con rischio
	// accettato (non scaduto) e falsi positivi; AcceptedExpiring30d i rischi
	// accettati aperti che scadono nei prossimi 30 giorni.
	AcceptedTotal       int64 `json:"accepted_total"`
	FalsePositiveTotal  int64 `json:"false_positive_total"`
	AcceptedExpiring30d int64 `json:"accepted_expiring_30d"`
	// Assets conta gli host distinti con finding aperti (il nome resta per
	// compatibilità; FindingHosts è lo stesso numero), Endpoints gli asset
	// distinti. I finding senza host non contano fra gli host.
	Assets       int64 `json:"assets"`
	FindingHosts int64 `json:"finding_hosts"`
	Endpoints    int64 `json:"endpoints"`
	NewLast24h   int64 `json:"new_last_24h"`
	// OverdueTotal conta i finding aperti oltre la scadenza SLA.
	OverdueTotal    int64          `json:"overdue_total"`
	ResolvedLast24h int64          `json:"resolved_last_24h"`
	TopAssets       []AssetSummary `json:"top_assets"`
	RecentRuns      []RecentRun    `json:"recent_runs"`
	// Hosts sono gli host dell'inventario (/api/hosts), non quelli dei
	// finding: per quelli c'è FindingHosts.
	Hosts     int64 `json:"hosts"`
	Workflows int64 `json:"workflows"`
	Plugins   int   `json:"plugins"`
}

// TrendPoint è un giorno dell'andamento: i finding aperti alla fine del
// giorno (UTC; per oggi, adesso), per gravità.
type TrendPoint struct {
	// Date è il giorno, AAAA-MM-GG.
	Date       string           `json:"date"`
	BySeverity map[string]int64 `json:"by_severity"`
	Total      int64            `json:"total"`
}

// FindingTrend è la risposta di GET /api/findings/trend: Days+1 punti, dal
// giorno di Days giorni fa a oggi.
type FindingTrend struct {
	Days        int          `json:"days"`
	GeneratedAt time.Time    `json:"generated_at"`
	Points      []TrendPoint `json:"points"`
	// Approximation spiega come si ricostruisce il passato (vedi
	// findings.Trend): non c'è uno storico degli stati giorno per giorno.
	Approximation string `json:"approximation"`
}
