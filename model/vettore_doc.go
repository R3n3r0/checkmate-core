package model

import "time"

// VettoreDoc è un documento del layer di conoscenza nella sua dimensione
// vettoriale/semantica (docs/DESIGN-AUDIT-PRODOTTO.md §9.2): un pezzo di testo
// — un finding, un asset, una relazione, l'osservazione di un agente, il
// contenuto di una pagina, l'output di un tool — con il suo embedding, su cui
// l'adapter vettoriale locale calcola la similarità coseno in Go, senza alcun
// backend esterno.
//
// La conoscenza è PARTIZIONATA per team + ingaggio, lo stesso modello d'accesso
// delle relazioni (services/relazioni.LeggiPer): la ricerca filtra SEMPRE per
// (team, ingaggio_id) e non travalica il perimetro. Il testo è sanitizzato
// (services/conoscenza.Sanitizza) e troncato: nessun valore di segreto vi
// finisce indicizzato.
//
// Lo stile è quello di Relation/Finding: varchar dimensionati per i campi
// corti, l'embedding come blob binario (non testo, così non diventa TEXT su
// MySQL), nessuna chiave esterna (team e ingaggio_id sono partizioni logiche,
// non vincoli).
type VettoreDoc struct {
	ID uint `gorm:"primaryKey"`
	// DocID è l'identificativo logico del documento nel suo partizionamento:
	// l'impronta del finding, dell'asset o della relazione, o un id scelto dal
	// produttore. È unico per (team, ingaggio_id): reindicizzare lo stesso
	// documento ne sostituisce la riga (services/conoscenza.Indicizza fa
	// cancella-e-inserisci come services/relazioni). varchar(191) sta sotto il
	// limite dell'indice di MySQL con utf8mb4.
	DocID string `gorm:"type:varchar(191);not null;index:idx_vettore_part,priority:3"`
	// Team e IngaggioID sono la partizione della conoscenza. IngaggioID 0 vuol
	// dire "nessun ingaggio" (conoscenza comune del team). L'indice composito
	// serve al filtro di Cerca, che li applica sempre.
	Team       string `gorm:"type:varchar(64);not null;index:idx_vettore_part,priority:1"`
	IngaggioID uint   `gorm:"not null;default:0;index:idx_vettore_part,priority:2"`
	// Kind è la natura del documento (finding, asset, relation, osservazione,
	// pagina, tool-output…), per filtrare la ricerca senza interpretare il
	// testo.
	Kind string `gorm:"type:varchar(100);not null;default:'';index"`
	// Testo è il testo indicizzato, già sanitizzato e troncato
	// (services/conoscenza): è contesto per la ricerca semantica, non la fonte
	// di verità. Senza tipo esplicito come Finding.Detail: GORM sceglie
	// longtext su MySQL e text altrove.
	Testo string
	// Embedding è il vettore []float32 serializzato in little-endian (4 byte per
	// componente). Binario, non testo: senza tipo esplicito GORM sceglie il tipo
	// binario del dialetto (bytea su Postgres, blob/longblob su SQLite/MySQL),
	// così non ha i limiti di TEXT e non passa mai per un confronto testuale.
	Embedding []byte
	// Dim è il numero di componenti dell'embedding: un confronto rapido prima di
	// deserializzare, e un modo per scartare vettori di modelli diversi.
	Dim int `gorm:"not null;default:0"`
	// VersioneModello identifica il modello di embeddings che ha prodotto il
	// vettore (es. "text-embedding-3-small"): vettori di modelli diversi non
	// sono confrontabili, la ricerca li ignora.
	VersioneModello string `gorm:"type:varchar(200);not null;default:''"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TableName fissa il nome della tabella.
func (VettoreDoc) TableName() string { return "vettore_docs" }
