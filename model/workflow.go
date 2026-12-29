package model

import (
	"time"

	"gorm.io/gorm"
)

// Questo file introduce il modello generico del "flow" tipo n8n. Sostituisce
// concettualmente le tabelle hardcoded per categoria (Scan/HealthCheck/Exploit):
// ogni passo di lavoro è un Node che istanzia un plugin, e i Node sono collegati
// da Edge in un grafo diretto (DAG) eseguito dall'engine.

// Workflow è un grafo di nodi-plugin collegati da edge.
type Workflow struct {
	gorm.Model
	Name    string `gorm:"type:varchar(150);not null"`
	Enabled bool   `gorm:"not null;default:true"`
	// Team è il team che possiede il workflow (services/accesso): chi lavora
	// per team vede e gestisce solo i workflow dei suoi team, e lancia
	// quelli comuni (vuoto). Run, trigger, finding e approvazioni seguono il
	// workflow.
	Team string `gorm:"type:varchar(64);not null;default:'';index"`
	// Params sono i parametri dichiarati (lista JSON di dto.WorkflowParam):
	// i nodi li usano come "{{params.<nome>}}" e i valori arrivano dal run
	// o dal trigger. Vuoto = nessun parametro.
	Params string
	// ScopeRev dice con quale regola sono calcolati gli ambiti dei run del
	// workflow (versione del calcolo e parametri Target, vedi
	// flow.RiallineaAmbiti): se cambia, gli ambiti salvati si ricalcolano.
	ScopeRev string `gorm:"type:varchar(64);not null;default:''"`
	Nodes    []Node `gorm:"foreignKey:WorkflowID;constraint:OnDelete:CASCADE"`
	Edges    []Edge `gorm:"foreignKey:WorkflowID;constraint:OnDelete:CASCADE"`
}

// Node è l'istanza di un plugin dentro un workflow, con la sua configurazione e
// la posizione sul canvas.
type Node struct {
	gorm.Model
	WorkflowID uint   `gorm:"not null;index"`
	Name       string `gorm:"type:varchar(150);not null"`
	// PluginID è l'ID dell'istanza nel registry: "<nome>@<runtime>",
	// es. "hello-scan@subprocess".
	PluginID string `gorm:"type:varchar(200);not null"`
	// Config è la configurazione del nodo (JSON), conforme al ConfigSchema del
	// manifest del plugin. Viene passata come Input.Config all'esecuzione.
	Config string
	PosX   int `gorm:"not null;default:0"`
	PosY   int `gorm:"not null;default:0"`
}

// Edge collega una porta di uscita di un nodo a una porta di ingresso di un
// altro nodo: l'output FromPort del nodo FromNode diventa l'input ToPort del
// nodo ToNode.
type Edge struct {
	gorm.Model
	WorkflowID uint   `gorm:"not null;index"`
	FromNodeID uint   `gorm:"not null"`
	FromPort   string `gorm:"type:varchar(100);not null"`
	ToNodeID   uint   `gorm:"not null"`
	ToPort     string `gorm:"type:varchar(100);not null"`
}

// RunStatus è lo stato di un'esecuzione (di un workflow o di un singolo nodo).
type RunStatus string

const (
	RunPending RunStatus = "PENDING"
	RunRunning RunStatus = "RUNNING"
	RunSuccess RunStatus = "SUCCESS"
	RunFailed  RunStatus = "FAILED"
	// RunSkipped: il nodo non è stato eseguito perché nessun edge a monte ha
	// prodotto un dato per esso (esecuzione condizionale del flow).
	RunSkipped RunStatus = "SKIPPED"
	// RunWaiting: il run (o il nodo) è fermo in attesa di una decisione
	// esterna, oggi l'approvazione di approval-gate@builtin. Il run resta
	// WAITING anche dopo un riavvio e prosegue quando arriva la decisione.
	RunWaiting RunStatus = "WAITING"
)

// WorkflowRun è un'esecuzione di un workflow.
type WorkflowRun struct {
	gorm.Model
	WorkflowID uint      `gorm:"not null;index"`
	Status     RunStatus `gorm:"type:varchar(20);not null"`
	Error      string
	// GraphHash è l'impronta del grafo eseguito (nodi con plugin e config,
	// edge): una ripresa è ammessa solo se il workflow ha ancora lo stesso
	// grafo. Vuota nei run salvati prima della ripresa.
	GraphHash string `gorm:"type:varchar(64)"`
	// ResumedFrom è il run ripreso da questo, se è una ripresa.
	ResumedFrom *uint `gorm:"index"`
	// Params sono i valori dei parametri del run (oggetto JSON), già
	// completati con i default; vuoto per un workflow senza parametri.
	Params string
	// Scope è l'ambito del run, l'impronta dei suoi parametri (vedi
	// flow.Ambito): finding, stato dei nodi e relazioni di un ambito si
	// aggiornano e si risolvono solo con i run dello stesso ambito. Vuoto
	// per un workflow senza parametri.
	Scope string `gorm:"type:varchar(64);not null;default:'';index"`
	// TriggerID è il trigger che ha lanciato il run; nil per un run a mano.
	TriggerID *uint
	// Lancio è chi ha lanciato il run e da dove (runctx.Lancio in JSON, vedi
	// services/flow/policy.go), come era al lancio: la prosecuzione dopo
	// un'approvazione e la ripresa lo rileggono da qui per le decisioni
	// della policy. Vuoto nei run salvati prima che si registrasse.
	Lancio string
	// Summary è il riepilogo del run (dto.RunDigest in JSON): finding per
	// gravità, cosa il run ha cambiato nello storico, nodi per esito. Si
	// calcola a fine run e resta anche quando l'output dei nodi viene
	// potato (services/flow/riepilogo.go).
	Summary string
	// OutputPruned: l'output dei nodi è stato tolto dalla pulizia dei run
	// vecchi. Restano esiti, errori, durate e Summary.
	OutputPruned bool      `gorm:"not null;default:false"`
	NodeRuns     []NodeRun `gorm:"foreignKey:RunID;constraint:OnDelete:CASCADE"`
}

// NodeRun è il risultato dell'esecuzione di un singolo nodo dentro un run.
type NodeRun struct {
	gorm.Model
	RunID  uint      `gorm:"not null;index"`
	NodeID uint      `gorm:"not null"`
	Status RunStatus `gorm:"type:varchar(20);not null"`
	// Output è il plugincontract.Output serializzato in JSON.
	//
	// I campi di testo lungo dei modelli non hanno un tipo esplicito: GORM
	// sceglie text su SQLite e Postgres e longtext su MySQL. Con "type:text"
	// MySQL crea un TEXT da 64 KiB, in cui l'output di uno scanner (nuclei,
	// nmap) non entra: il run non si salvava, e un backup fatto su SQLite o
	// Postgres non si ripristinava su MySQL (services/backup lo verifica).
	Output string
	Error  string
	// Iterazione identifica il giro del ciclo, quando il nodo sta a valle di uno
	// che itera: vuoto per un'esecuzione normale, "3" al terzo elemento, "1.2"
	// con cicli annidati. Un nodo dentro un ciclo ha quindi piu' NodeRun.
	Iterazione string `gorm:"type:varchar(60)"`
	// Reused: il nodo non è stato eseguito in questo run, l'esito viene dal
	// run ripreso. I suoi finding contano come visti ma non risolvono nulla.
	Reused bool `gorm:"not null;default:false"`
	// CicloCompleto, per un nodo che itera: il ciclo è arrivato in fondo senza
	// errori, e una ripresa può riusarlo intero.
	CicloCompleto bool `gorm:"not null;default:false"`
	// DurataMs è il tempo impiegato dal plugin, in millisecondi: zero per un
	// nodo saltato, riusato o salvato prima che la durata si misurasse.
	DurataMs int64 `gorm:"not null;default:0"`
	// Policy è la decisione della policy sul nodo (dto.PolicyDecision in
	// JSON: esito, regola, motivo), presa appena prima che il plugin
	// girasse; c'è anche quando la policy l'ha negato. Vuota per un nodo
	// riusato, saltato o salvato prima della policy. Senza tipo esplicito,
	// come Output.
	Policy string
}

// WorkflowRevision è una versione salvata di un workflow: il workflow
// com'era dopo una create, un update o un ripristino, nel formato di
// export (dto.WorkflowExport, con gli ID dei nodi). Version parte da 1 per
// ogni workflow.
type WorkflowRevision struct {
	ID         uint   `gorm:"primaryKey"`
	WorkflowID uint   `gorm:"not null;uniqueIndex:idx_workflow_revision"`
	Version    int    `gorm:"not null;uniqueIndex:idx_workflow_revision"`
	Name       string `gorm:"type:varchar(150);not null"`
	NodeCount  int    `gorm:"not null;default:0"`
	// Actor è chi l'ha salvata, come nell'audit log; vuoto se non si sa.
	Actor     string `gorm:"type:varchar(320);not null;default:''"`
	Snapshot  string `gorm:"not null"`
	CreatedAt time.Time
}
