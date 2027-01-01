package dto

// CatalogEntry è un playbook offerto dal Workflow Hub: i metadati per la card
// nella dashboard, senza i nodi (quelli arrivano solo all'installazione).
type CatalogEntry struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	NodeCount   int      `json:"node_count"`
	// Price è "free" per i playbook open. I playbook a pagamento arriveranno da
	// un feed esterno (edizione commerciale): il campo esiste già così la UI
	// distingue free e paid senza cambiare forma.
	Price string `json:"price"`
	// Source è l'origine del playbook: "bundled" (incorporato nel binario) o
	// "feed" (catalogo remoto dell'edizione commerciale).
	Source string `json:"source"`
}

// CatalogListResponse è l'elenco del catalogo (GET /api/catalog).
type CatalogListResponse struct {
	Entries []CatalogEntry `json:"entries"`
}
