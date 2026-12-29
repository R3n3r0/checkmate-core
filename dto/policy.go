package dto

import "time"

// PolicyDecision è la decisione della policy (services/policy) su un nodo,
// come si registra nel NodeRun.
type PolicyDecision struct {
	// Esito è "consenti", "nega" o "approvazione".
	Esito string `json:"esito"`
	// Regola è l'ID della regola che ha deciso, "bersagli:<team>" per il
	// controllo dei bersagli sugli ambiti autorizzati, "compatibilita" se
	// nessuna regola ha negato e il controllo non vale per il nodo.
	Regola string `json:"regola"`
	// Motivo è leggibile e non contiene valori di segreti.
	Motivo string `json:"motivo"`
	// SoloRegistra: il nodo è partito solo perché il suo team è in modalità
	// "registra" sui bersagli; in "applica" sarebbe stato negato, e il
	// motivo dice perché.
	SoloRegistra bool `json:"solo_registra,omitempty"`
	// Netguard è la modalità con cui netguard ha applicato gli ambiti
	// autorizzati alle connessioni del nodo ("applica": rifiutate quelle
	// fuori; "registra": scritte nel log). Assente se il nodo non li ha
	// ricevuti.
	Netguard string `json:"netguard,omitempty"`
	// Approvazione, con esito "approvazione" in un run, è la richiesta che
	// la policy ha aperto per il nodo (services/approvals): in attesa, il
	// nodo è WAITING; approvata, il nodo è partito. Assente nelle
	// previsioni e negli altri esiti.
	Approvazione *PolicyApproval `json:"approvazione,omitempty"`
}

// PolicyApproval è la richiesta di approvazione aperta dalla policy per un
// nodo, come la ricorda la sua decisione nel run.
type PolicyApproval struct {
	// ID è la richiesta (GET /api/approvals/:id).
	ID uint `json:"id"`
	// Stato è pending, approved, rejected o expired.
	Stato string `json:"stato"`
	// DecisaDa è chi l'ha decisa, se è decisa.
	DecisaDa string `json:"decisa_da,omitempty"`
	// Scade è la scadenza della richiesta (UTC).
	Scade *time.Time `json:"scade,omitempty"`
}

// NodePolicyPreview è cosa deciderebbe la policy su un nodo se il workflow
// partisse ora (GET /api/workflows/:id/policy): una previsione, calcolata
// sulla sola config del nodo, senza gli ingressi.
type NodePolicyPreview struct {
	NodeID   uint   `json:"node_id"`
	NodeName string `json:"node_name"`
	PluginID string `json:"plugin_id"`
	PolicyDecision
}

// WorkflowPolicyPreview è la previsione della policy per tutti i nodi di un
// workflow, con l'origine con cui si è calcolata.
type WorkflowPolicyPreview struct {
	WorkflowID uint                `json:"workflow_id"`
	Origine    string              `json:"origine"`
	Items      []NodePolicyPreview `json:"items"`
}
