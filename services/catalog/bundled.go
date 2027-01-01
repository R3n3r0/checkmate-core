package catalog

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"sort"

	"go-va-continous-scanner/dto"
)

// playbookFS incorpora i playbook gratuiti e il loro manifest. Sono gli stessi
// file JSON che l'API esporta (formato checkmate.workflow/v1): validati a mano
// con POST /api/workflows e poi esportati, così l'import non fallisce mai.
//
//go:embed playbooks/*.json
var playbookFS embed.FS

const cartellaPlaybook = "playbooks"

// vocManifest è una riga di playbooks/catalog.json: i metadati editoriali più
// il nome del file col playbook. Prezzo e origine non stanno nel file: li
// impone BundledSource (free/bundled).
type vocManifest struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	Tags        []string `json:"tags"`
	File        string   `json:"file"`
}

// bundledSource serve i playbook incorporati nel binario.
type bundledSource struct {
	entries []dto.CatalogEntry
	wf      map[string]*dto.WorkflowExport
}

// Bundled legge il manifest e i playbook incorporati una volta sola all'avvio.
// Un errore qui è un errore di build (file mancante o JSON malformato), non di
// runtime: va segnalato a chi avvia, non nascosto.
func Bundled() (Source, error) {
	raw, err := playbookFS.ReadFile(path.Join(cartellaPlaybook, "catalog.json"))
	if err != nil {
		return nil, fmt.Errorf("manifest del catalogo: %w", err)
	}
	var manifest []vocManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("manifest del catalogo non valido: %w", err)
	}
	b := &bundledSource{wf: make(map[string]*dto.WorkflowExport, len(manifest))}
	for _, v := range manifest {
		pbRaw, err := playbookFS.ReadFile(path.Join(cartellaPlaybook, v.File))
		if err != nil {
			return nil, fmt.Errorf("playbook %q: %w", v.ID, err)
		}
		var wf dto.WorkflowExport
		if err := json.Unmarshal(pbRaw, &wf); err != nil {
			return nil, fmt.Errorf("playbook %q non valido: %w", v.ID, err)
		}
		b.wf[v.ID] = &wf
		b.entries = append(b.entries, dto.CatalogEntry{
			ID:          v.ID,
			Title:       v.Title,
			Description: v.Description,
			Category:    v.Category,
			Tags:        v.Tags,
			NodeCount:   len(wf.Nodes),
			Price:       "free",
			Source:      "bundled",
		})
	}
	sort.Slice(b.entries, func(i, j int) bool { return b.entries[i].Title < b.entries[j].Title })
	return b, nil
}

func (b *bundledSource) List() []dto.CatalogEntry {
	out := make([]dto.CatalogEntry, len(b.entries))
	copy(out, b.entries)
	return out
}

func (b *bundledSource) Get(id string) (*dto.WorkflowExport, bool) {
	wf, ok := b.wf[id]
	return wf, ok
}
