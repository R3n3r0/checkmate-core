package backup

import (
	"go-va-continous-scanner/model"
)

// tabella è una tabella del backup.
type tabella struct {
	modello any
	// gruppo è "" per le tabelle sempre esportate, GruppoRun o GruppoAudit
	// per quelle facoltative.
	gruppo string
}

// tabelle sono le tabelle del backup, in ordine di dipendenza: ogni tabella
// viene dopo quelle a cui le sue chiavi esterne puntano. L'export le scrive in
// quest'ordine e il ripristino le cancella al contrario.
//
// Una tabella nuova in services/startup (migrate) va aggiunta qui o in
// escluse: lo verifica TestTabelleComeLaMigrazione.
var tabelle = []tabella{
	{modello: &model.Service{}},
	{modello: &model.Host{}},
	{modello: &model.PortEnable{}},
	{modello: &model.Workflow{}},
	{modello: &model.WorkflowRevision{}},
	{modello: &model.Node{}},
	{modello: &model.Edge{}},
	{modello: &model.Trigger{}},
	{modello: &model.PluginState{}},
	// Le relazioni materializzate seguono i nodi che le hanno emesse.
	{modello: &model.Relation{}},
	{modello: &model.InstalledPlugin{}},
	{modello: &model.WorkflowRun{}, gruppo: GruppoRun},
	{modello: &model.NodeRun{}, gruppo: GruppoRun},
	// Le richieste di approvazione seguono i run che tengono fermi.
	{modello: &model.Approval{}, gruppo: GruppoRun},
	{modello: &model.Finding{}},
	{modello: &model.FindingEvent{}},
	{modello: &model.FindingTriageEvent{}},
	{modello: &model.FindingComment{}},
	{modello: &model.AssetMeta{}},
	{modello: &model.User{}},
	// I token API della console: solo lo sha256, come le sessioni, ma sono
	// configurazione che deve sopravvivere a un ripristino.
	{modello: &model.APIKey{}},
	// Le regole di policy della console: configurazione, senza chiavi
	// esterne. La loro versione è una riga di settings, subito dopo le
	// modalità.
	{modello: &model.PolicyRule{}},
	// Le modalità del controllo dei bersagli: stessa versione delle regole.
	{modello: &model.PolicyTargetMode{}},
	// Gli ingaggi/perimetro della console (services/engagementstore):
	// configurazione, senza chiavi esterne. La loro versione è una riga di
	// settings, come per le regole di policy.
	{modello: &model.Engagement{}},
	// I documenti vettoriali del layer di conoscenza (services/conoscenza):
	// senza chiavi esterne, partizionati per team e ingaggio. Vuota se il
	// vettoriale non è mai stato configurato.
	{modello: &model.VettoreDoc{}},
	{modello: &model.Setting{}},
	{modello: &model.AuditEvent{}, gruppo: GruppoAudit},
}

// escluse sono le tabelle che il backup non porta mai, ma che il ripristino
// crea (Migrate) e svuota: le sessioni SSO, che sono credenziali, e i turni
// dei trigger, che valgono solo per le istanze che girano ora (dopo un
// ripristino la rotazione degli asset riparte dai più critici).
//
// schema_migrations è il registro locale delle migrazioni versionate: non è
// portabile fra istanze (le somme e i tempi valgono per questa), quindi non si
// esporta. Il ripristino la ricrea vuota (Migrate) e l'avvio successivo
// riconosce lo stato: il DB ripristinato ha le tabelle dei dati ma
// schema_migrations vuota, così services/startup/migrations adotta la baseline
// 0001 senza rieseguirla (lo schema è già corrente perché Migrate ha fatto
// l'AutoMigrate). Ciclo chiuso, coerente con le altre escluse.
var escluse = []any{&model.Session{}, &model.TriggerLease{}, &model.TriggerAssetRun{}, &model.SchemaMigration{}}

// catalogo è la tabella dei dati di riferimento: l'avvio del server la
// riempie da sé (seed dei servizi), quindi non rende «non vuoto» un database
// appena creato. Il ripristino la sostituisce con quella del backup.
const catalogo = "services"
