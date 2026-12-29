package dto

import (
	"encoding/json"
	"time"
)

// NodeStateDTO descrive lo stato persistente di un nodo
// (GET /api/workflows/:id/state). Il contenuto non c'è: è del plugin, e lo
// si vede solo nei backup.
type NodeStateDTO struct {
	NodeID uint `json:"node_id"`
	// Scope è l'ambito dello stato (l'impronta dei parametri dei run che
	// l'hanno scritto); vuoto per un workflow senza parametri. Un nodo ha
	// uno stato per ambito.
	Scope     string    `json:"scope,omitempty"`
	PluginID  string    `json:"plugin_id"`
	Size      int       `json:"size"`
	RunID     uint      `json:"run_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WorkflowCreateRequest crea un workflow con i suoi nodi ed edge in un colpo.
// Gli edge referenziano i nodi tramite una chiave lato client (Key), perché gli
// ID definitivi dei nodi vengono assegnati dal database al momento della create.
type WorkflowCreateRequest struct {
	Name string `json:"name" binding:"required"`
	// Team è il team del workflow (services/accesso); vuoto = comune. Senza
	// il campo: l'unico team di chi lo crea, o comune.
	Team *string `json:"team,omitempty"`
	// Params sono i parametri che il workflow chiede a ogni esecuzione: i
	// nodi li usano nella config come "{{params.<nome>}}", e i valori
	// arrivano dal run o dal trigger (vedi services/flow/parametri.go).
	Params []WorkflowParam `json:"params,omitempty"`
	Nodes  []NodeCreateDTO `json:"nodes" binding:"required,dive"`
	Edges  []EdgeCreateDTO `json:"edges" binding:"dive"`
}

// WorkflowParam è un parametro dichiarato da un workflow.
type WorkflowParam struct {
	// Name è il nome usato nei segnaposto: minuscole, cifre e _, a partire
	// da una lettera.
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	// Type è string (un testo) o list (una lista di testi).
	Type string `json:"type"`
	// Required: il run e il trigger devono dare un valore, se non c'è
	// Default.
	Required bool `json:"required,omitempty"`
	// Default è il valore usato quando il run non ne dà uno: una stringa
	// o una lista di stringhe, secondo Type.
	Default any `json:"default,omitempty"`
	// Target: il valore dice su cosa gira il run (un dominio, una lista di
	// host). Se almeno un parametro è Target, solo questi separano i finding
	// per bersaglio; gli altri (opzioni, soglie) si possono cambiare senza
	// aprire un ambito nuovo. Senza nessun Target contano tutti.
	Target bool `json:"target,omitempty"`
}

type NodeCreateDTO struct {
	// ID è facoltativo e vale solo nell'update: l'ID di un nodo che il
	// workflow ha già (come lo restituisce la GET). Quel nodo viene
	// aggiornato sul posto e conserva l'ID, così i run archiviati e i finding
	// restano legati a lui. Senza ID, o con un ID che il workflow non ha, il
	// nodo è nuovo. Nella create è ignorato.
	ID uint `json:"id,omitempty"`
	// Key è un identificatore lato client usato dagli edge per riferirsi al nodo.
	Key      string          `json:"key" binding:"required"`
	Name     string          `json:"name" binding:"required"`
	PluginID string          `json:"plugin_id" binding:"required"` // es. "hello-scan@subprocess"
	Config   json.RawMessage `json:"config,omitempty"`
	PosX     int             `json:"pos_x"`
	PosY     int             `json:"pos_y"`
}

type EdgeCreateDTO struct {
	FromKey  string `json:"from_key" binding:"required"`
	FromPort string `json:"from_port" binding:"required"`
	ToKey    string `json:"to_key" binding:"required"`
	ToPort   string `json:"to_port" binding:"required"`
}

// WorkflowUpdateRequest sostituisce nome e topologia di un workflow esistente.
// Il client invia sempre il grafo completo, non un delta: i nodi con l'ID di
// un nodo esistente (e lo stesso plugin) vengono aggiornati sul posto, quelli
// senza vengono creati, quelli del workflow che non compaiono più vengono
// cancellati. Gli edge vengono sempre ricreati. Un client che non manda ID
// ottiene la semantica di sempre: topologia ricreata in blocco.
type WorkflowUpdateRequest struct {
	Name string `json:"name" binding:"required"`
	// Team, se presente, sposta il workflow in un altro team ("" = comune);
	// senza il campo resta dov'è.
	Team    *string         `json:"team,omitempty"`
	Enabled *bool           `json:"enabled,omitempty"`
	Params  []WorkflowParam `json:"params,omitempty"`
	Nodes   []NodeCreateDTO `json:"nodes" binding:"required,dive"`
	Edges   []EdgeCreateDTO `json:"edges" binding:"dive"`
}

// WorkflowEnabledRequest abilita o disabilita un workflow senza toccarne la
// topologia (PUT /workflows/:id/enabled).
type WorkflowEnabledRequest struct {
	Enabled *bool `json:"enabled" binding:"required"`
}

// WorkflowSummary è la riga della lista dei workflow: niente topologia, solo
// quanto serve a popolare un menu "apri flow".
type WorkflowSummary struct {
	ID        uint   `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Team      string `json:"team"`
	NodeCount int    `json:"node_count"`
	// ParamCount è quanti parametri chiede il workflow.
	ParamCount int       `json:"param_count"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// WorkflowResponse rappresenta un workflow con la sua topologia.
type WorkflowResponse struct {
	ID      uint            `json:"id"`
	Name    string          `json:"name"`
	Enabled bool            `json:"enabled"`
	Team    string          `json:"team"`
	Params  []WorkflowParam `json:"params"`
	Nodes   []NodeResponse  `json:"nodes"`
	Edges   []EdgeResponse  `json:"edges"`
}

type NodeResponse struct {
	ID       uint            `json:"id"`
	Name     string          `json:"name"`
	PluginID string          `json:"plugin_id"`
	Config   json.RawMessage `json:"config,omitempty"`
	PosX     int             `json:"pos_x"`
	PosY     int             `json:"pos_y"`
}

type EdgeResponse struct {
	ID         uint   `json:"id"`
	FromNodeID uint   `json:"from_node_id"`
	FromPort   string `json:"from_port"`
	ToNodeID   uint   `json:"to_node_id"`
	ToPort     string `json:"to_port"`
}
