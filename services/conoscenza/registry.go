package conoscenza

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"gorm.io/gorm"
)

// errDiscrepanzaVettori: l'embedder ha reso un numero di vettori diverso dai
// testi chiesti (o un vettore vuoto). È un errore interno, non un fallimento di
// disponibilità: a differenza del no-op a vettoriale spento, qui qualcosa non
// torna.
var errDiscrepanzaVettori = errors.New("conoscenza: numero di vettori restituiti incoerente")

// AdapterDefault è il nome dell'adapter vettoriale di default (locale).
const AdapterDefault = "locale"

// FabbricaVettoriale costruisce un IndiceVettoriale da db ed embedder. Un nuovo
// backend (pgvector, Qdrant, Weaviate…) si aggiunge registrando la sua fabbrica
// con RegistraVettoriale: zero modifiche ai chiamanti (§9.5).
type FabbricaVettoriale func(db *gorm.DB, embedder Embedder) IndiceVettoriale

var (
	regMu        sync.RWMutex
	registroVett = map[string]FabbricaVettoriale{
		AdapterDefault: NuovoIndiceLocale,
	}
)

// RegistraVettoriale registra (o sostituisce) la fabbrica di un adapter
// vettoriale sotto un nome. Pensato per init() di un package di backend.
func RegistraVettoriale(nome string, f FabbricaVettoriale) {
	if nome == "" || f == nil {
		return
	}
	regMu.Lock()
	registroVett[nome] = f
	regMu.Unlock()
}

// AdapterVettoriali elenca i nomi registrati, ordinati.
func AdapterVettoriali() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	nomi := make([]string, 0, len(registroVett))
	for n := range registroVett {
		nomi = append(nomi, n)
	}
	sort.Strings(nomi)
	return nomi
}

// NuovoIndice è il punto d'ingresso che il wiring usa per costruire l'indice
// vettoriale da config/flag. A vettoriale spento (cfg non attiva) torna il
// no-op, senza errore: il layer semantico è un plus, non un gate (FAIL-OPEN),
// e il comportamento resta identico a oggi. Ad adapter sconosciuto torna un
// errore, perché è un errore di configurazione, non di disponibilità.
func NuovoIndice(adapter string, cfg Config, db *gorm.DB) (IndiceVettoriale, error) {
	if !cfg.Attivo() {
		return indiceSpento{}, nil
	}
	if adapter == "" {
		adapter = AdapterDefault
	}
	regMu.RLock()
	f, ok := registroVett[adapter]
	regMu.RUnlock()
	if !ok {
		return indiceSpento{}, fmt.Errorf("conoscenza: adapter vettoriale sconosciuto %q (disponibili: %v)", adapter, AdapterVettoriali())
	}
	emb, err := nuovoClientEmbeddings(cfg)
	if err != nil {
		return indiceSpento{}, err
	}
	return f(db, emb), nil
}
