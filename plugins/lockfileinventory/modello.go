package main

// Pacchetto e' una riga dell'inventario.
type Pacchetto struct {
	Asset      string `json:"asset,omitempty"`
	Nome       string `json:"name"`
	Versione   string `json:"version"`
	Ecosistema string `json:"ecosystem"`
	Purl       string `json:"purl"`
	File       string `json:"file"`
	Origine    string `json:"origin"`
	Dev        bool   `json:"dev,omitempty"`
}

// nonRisolta e' una dipendenza che non va a osv-lookup.
type nonRisolta struct {
	Nome     string `json:"name"`
	Versione string `json:"version,omitempty"`
	File     string `json:"file"`
	Motivo   string `json:"reason"`
}
