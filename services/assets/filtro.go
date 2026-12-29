package assets

import (
	"slices"
	"strings"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/findings"
	"gorm.io/gorm"
)

// Filter sono i filtri di GET /api/assets.
type Filter struct {
	// Tag esatto, Owner esatto, Criticality minima; NoValue in Owner o
	// Criticality seleziona gli host che non li hanno.
	Tag, Owner, Criticality string
	// Status esatto (confirmed, discovered, excluded); vuoto = tutti.
	Status string
	// Search cerca in host, owner e note.
	Search string
	// Accesso, se non nil, tiene i soli asset dei team che vede (comuni
	// compresi) e conta i soli finding dei suoi workflow.
	Accesso    *accesso.Accesso
	Page, Size int
}

// ParseFilter legge i filtri dai parametri di query. get è c.Query.
func ParseFilter(get func(string) string) (Filter, error) {
	// tag, owner e criticality si leggono come nei finding, così i due
	// elenchi rifiutano e accettano gli stessi valori.
	ff, err := findings.ParseFilter(func(k string) string {
		switch k {
		case "tag", "owner", "criticality", "page", "size":
			return get(k)
		}
		return ""
	})
	if err != nil {
		return Filter{}, err
	}
	f := Filter{Tag: ff.Tag, Owner: ff.Owner, Criticality: ff.Criticality, Search: strings.TrimSpace(get("search")),
		Page: ff.Page, Size: ff.Size}
	if st := strings.TrimSpace(get("status")); st != "" {
		if !slices.Contains(model.AssetStatuses, st) {
			return Filter{}, invalid("status deve essere confirmed, discovered o excluded")
		}
		f.Status = st
	}
	if get("size") == "" {
		f.Size = DefaultPageSize
	}
	f.Size = min(max(f.Size, 1), MaxPageSize)
	return f, nil
}

// likeEscape prepara un termine per LIKE ... ESCAPE '!' (vedi findings).
func likeEscape(s string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return "%" + strings.ToLower(r.Replace(s)) + "%"
}

func (s *Store) filtered(f Filter) *gorm.DB {
	q := s.db.Model(&model.AssetMeta{})
	if f.Accesso != nil && !f.Accesso.Tutto {
		q = q.Where("team IN ?", f.Accesso.Visibili())
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Tag != "" {
		q = q.Where("tags LIKE ? ESCAPE '!'", findings.TagPattern(f.Tag))
	}
	switch f.Owner {
	case "":
	case findings.NoValue:
		q = q.Where("owner = ?", "")
	default:
		q = q.Where("owner = ?", f.Owner)
	}
	switch f.Criticality {
	case "":
	case findings.NoValue:
		q = q.Where("criticality_rank = ?", 0)
	default:
		q = q.Where("criticality_rank >= ?", model.CriticalityRankOf(f.Criticality))
	}
	if f.Search != "" {
		p := likeEscape(f.Search)
		q = q.Where("(LOWER(host) LIKE ? ESCAPE '!' OR LOWER(owner) LIKE ? ESCAPE '!' OR LOWER(notes) LIKE ? ESCAPE '!')", p, p, p)
	}
	return q
}
