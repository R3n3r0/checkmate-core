package dto

import "time"

// AssetRequest è il body di POST e PUT /api/assets. Host viene normalizzato
// come l'host dei finding (http://Example.com:8080/x → example.com); Tags
// sono portati in minuscolo e senza doppioni; Criticality vuota vuol dire non
// assegnata.
type AssetRequest struct {
	Host        string   `json:"host"`
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	Criticality string   `json:"criticality"`
	Notes       string   `json:"notes"`
	// Status è confirmed, discovered o excluded. Vuoto: confirmed nella
	// creazione, invariato nella modifica (cambiare il proprietario di un
	// host scoperto non lo conferma).
	Status string `json:"status,omitempty"`
	// Team è il team che vede e gestisce l'asset; vuoto = comune. Senza il
	// campo: alla creazione l'unico team di chi lo crea (o comune), alla
	// modifica invariato.
	Team *string `json:"team,omitempty"`
}

// AssetDTO sono i metadati di un host come li vede il client, con i suoi
// finding aperti.
type AssetDTO struct {
	ID          uint      `json:"id"`
	Host        string    `json:"host"`
	Owner       string    `json:"owner"`
	Tags        []string  `json:"tags"`
	Criticality string    `json:"criticality"`
	Notes       string    `json:"notes"`
	Team        string    `json:"team"`
	UpdatedBy   string    `json:"updated_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Status è confirmed, discovered (trovato da un run) o excluded; Source
	// chi l'ha trovato; FirstSeen e LastSeen il primo e l'ultimo run che
	// l'ha visto (assenti se nessuno).
	Status    string     `json:"status"`
	Source    string     `json:"source,omitempty"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	// Open sono i finding aperti dell'host e MaxSeverity la loro gravità
	// massima ("" se non ce ne sono).
	Open        int64  `json:"open"`
	MaxSeverity string `json:"max_severity"`
}

// AssetPage è una pagina di GET /api/assets.
type AssetPage struct {
	Items []AssetDTO `json:"items"`
	Total int64      `json:"total"`
}
