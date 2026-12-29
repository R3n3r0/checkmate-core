package conoscenza

import (
	"context"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// L'adapter vettoriale LOCALE è il default: tiene i documenti in model.VettoreDoc
// e calcola la similarità coseno in Go, senza alcuna dipendenza esterna — così
// compila e gira identico su macOS (sviluppo) e in Docker/Linux (produzione).
// Gli embedding li calcola un Embedder (endpoint OpenAI-compatibile privato,
// SSRF-safe). Cerca filtra SEMPRE per team + ingaggioID.

const (
	// maxCandidati è il tetto dei documenti caricati in memoria per una ricerca
	// dentro una partizione: il coseno si calcola su di loro. La partizione
	// (team + ingaggio) tiene già basso il numero; il tetto è una rete di
	// sicurezza contro una partizione enorme.
	maxCandidati = 20000
	// scritturaInLotti è la dimensione dei batch di inserimento.
	scritturaInLotti = 200
)

// indiceLocale è l'IndiceVettoriale locale.
type indiceLocale struct {
	db       *gorm.DB
	embedder Embedder
}

// NuovoIndiceLocale costruisce l'adapter locale su db con l'embedder dato.
func NuovoIndiceLocale(db *gorm.DB, embedder Embedder) IndiceVettoriale {
	if db == nil || embedder == nil {
		return indiceSpento{}
	}
	return &indiceLocale{db: db, embedder: embedder}
}

func (i *indiceLocale) Attivo() bool { return true }

// deduplicaDocumenti tiene l'ultimo documento per ogni chiave logica
// (team, ingaggioID, ID), preservando l'ordine della prima comparsa: così un
// lotto con chiavi ripetute non lascia righe doppie dopo delete-poi-insert.
func deduplicaDocumenti(doc []Documento) []Documento {
	type chiave struct {
		team     string
		ingaggio uint
		id       string
	}
	ultimo := make(map[chiave]int, len(doc))
	ordine := make([]chiave, 0, len(doc))
	for n, d := range doc {
		k := chiave{d.Team, d.IngaggioID, d.ID}
		if _, visto := ultimo[k]; !visto {
			ordine = append(ordine, k)
		}
		ultimo[k] = n
	}
	if len(ordine) == len(doc) {
		return doc
	}
	out := make([]Documento, 0, len(ordine))
	for _, k := range ordine {
		out = append(out, doc[ultimo[k]])
	}
	return out
}

// Indicizza sanitizza e tronca il testo, calcola gli embedding e scrive i
// documenti sostituendo quelli con lo stesso (team, ingaggioID, ID) —
// cancella-e-inserisci come services/relazioni. Un documento col testo vuoto
// dopo la sanitizzazione si salta. I documenti con la stessa chiave logica
// (team, ingaggioID, ID) nello stesso lotto sono deduplicati tenendo l'ultimo:
// delete-poi-insert non li distinguerebbe e lascerebbe righe doppie.
func (i *indiceLocale) Indicizza(ctx context.Context, doc ...Documento) error {
	doc = deduplicaDocumenti(doc)
	tipo := make([]Documento, 0, len(doc))
	testi := make([]string, 0, len(doc))
	for _, d := range doc {
		t := Sanitizza(d.Testo)
		if t == "" || strings.TrimSpace(d.ID) == "" {
			continue
		}
		d.Testo = t
		tipo = append(tipo, d)
		testi = append(testi, t)
	}
	if len(tipo) == 0 {
		return nil
	}
	vettori, err := i.embedder.Embedding(ctx, testi)
	if err != nil {
		return err
	}
	if len(vettori) != len(tipo) {
		return errDiscrepanzaVettori
	}
	versione := i.embedder.Versione()
	ora := time.Now().UTC()
	righe := make([]model.VettoreDoc, 0, len(tipo))
	for n, d := range tipo {
		righe = append(righe, model.VettoreDoc{
			DocID: d.ID, Team: d.Team, IngaggioID: d.IngaggioID, Kind: d.Kind,
			Testo: d.Testo, Embedding: serializzaEmbedding(vettori[n]), Dim: len(vettori[n]),
			VersioneModello: versione, CreatedAt: ora, UpdatedAt: ora,
		})
	}
	return i.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, r := range righe {
			if err := tx.Where("team = ? AND ingaggio_id = ? AND doc_id = ?", r.Team, r.IngaggioID, r.DocID).
				Delete(&model.VettoreDoc{}).Error; err != nil {
				return err
			}
		}
		return tx.CreateInBatches(&righe, scritturaInLotti).Error
	})
}

// Cerca calcola l'embedding del testo e torna i k documenti più simili dentro
// la partizione (team + ingaggioID SEMPRE applicati; Kind se dato). Il
// punteggio è il coseno; si ordina dal più alto, a parità per DocID crescente
// (deterministico). Vettori di una versione di modello diversa da quella
// corrente si ignorano: non sono confrontabili.
//
// Il filtro di partizione (team + ingaggioID) è imposto SEMPRE e la ricerca non
// attraversa mai team/ingaggio; ma Cerca NON verifica che il chiamante sia
// abilitato al team indicato nei Filtri. Il chiamante (controller/planner) DEVE
// aver già validato il perimetro con accesso.Vede prima di passare i Filtri —
// come il Grafo delega a relazioni.LeggiPer.
func (i *indiceLocale) Cerca(ctx context.Context, testo string, filtri Filtri, k int) ([]Risultato, error) {
	if k <= 0 {
		return nil, nil
	}
	t := Sanitizza(testo)
	if t == "" {
		return nil, nil
	}
	vettori, err := i.embedder.Embedding(ctx, []string{t})
	if err != nil {
		return nil, err
	}
	if len(vettori) != 1 || len(vettori[0]) == 0 {
		return nil, errDiscrepanzaVettori
	}
	query := vettori[0]
	versione := i.embedder.Versione()

	q := i.db.WithContext(ctx).Model(&model.VettoreDoc{}).
		Where("team = ? AND ingaggio_id = ?", filtri.Team, filtri.IngaggioID).
		Where("versione_modello = ? AND dim = ?", versione, len(query))
	if filtri.Kind != "" {
		q = q.Where("kind = ?", filtri.Kind)
	}
	// id DESC: se la partizione supera maxCandidati, il taglio tiene i documenti
	// più recenti (non i più vecchi) nel ranking.
	var righe []model.VettoreDoc
	if err := q.Order("id DESC").Limit(maxCandidati).Find(&righe).Error; err != nil {
		return nil, err
	}

	out := make([]Risultato, 0, len(righe))
	for _, r := range righe {
		emb := deserializzaEmbedding(r.Embedding)
		if len(emb) == 0 {
			continue
		}
		out = append(out, Risultato{
			ID: r.DocID, Testo: r.Testo, Kind: r.Kind, Team: r.Team, IngaggioID: r.IngaggioID,
			Punteggio: coseno(query, emb),
		})
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Punteggio != out[b].Punteggio {
			return out[a].Punteggio > out[b].Punteggio
		}
		return out[a].ID < out[b].ID
	})
	if len(out) > k {
		out = out[:k]
	}
	return out, nil
}
