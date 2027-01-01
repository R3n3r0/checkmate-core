/* ---------- Workflow Hub: catalogo dei playbook ---------- */

/**
 * Una voce del Workflow Hub (GET /api/catalog): i metadati per la card, senza
 * i nodi — quelli arrivano solo installando (POST /api/catalog/:id/install).
 */
export interface CatalogEntry {
  id: string;
  title: string;
  description: string;
  category?: string;
  tags?: string[];
  node_count: number;
  /** "free" per i playbook open; i paid arriveranno da un feed esterno. */
  price: string;
  /** "bundled" (nel binario) o "feed" (catalogo remoto commerciale). */
  source: string;
}

/** Risposta di GET /api/catalog. */
export interface CatalogListResponse {
  entries: CatalogEntry[];
}
