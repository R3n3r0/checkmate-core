package cloudranges

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Caricamento

// Valida controlla le opzioni e ritorna i provider in ordine canonico.
func (o Opzioni) Valida() ([]string, time.Duration, error) {
	ttl := o.TTL
	if ttl == 0 {
		ttl = TTLDefault
	}
	if ttl < time.Minute || ttl > TTLMassimo {
		return nil, 0, fmt.Errorf("TTL degli elenchi cloud fuori scala (1 minuto - %d giorni)", int(TTLMassimo.Hours()/24))
	}
	if len(o.Provider) == 0 {
		return append([]string{}, Tutti...), ttl, nil
	}
	chiesti := map[string]bool{}
	for _, p := range o.Provider {
		p = strings.ToLower(strings.TrimSpace(p))
		if !noto(p) {
			return nil, 0, fmt.Errorf("provider cloud %q sconosciuto (usa %s)", enrich.Tronca(p, 40), strings.Join(Tutti, ", "))
		}
		chiesti[p] = true
	}
	var out []string
	for _, p := range Tutti {
		if chiesti[p] {
			out = append(out, p)
		}
	}
	return out, ttl, nil
}

func noto(p string) bool {
	for _, x := range Tutti {
		if x == p {
			return true
		}
	}
	return false
}

// Carica costruisce l'indice dei provider richiesti. Non fallisce per la rete
// (ripiega su cache e snapshot, con un avviso nella Fonte): fallisce solo per
// opzioni non valide, contesto scaduto o snapshot illeggibile.
func Carica(ctx context.Context, o Opzioni) (*Indice, error) {
	provider, ttl, err := o.Valida()
	if err != nil {
		return nil, err
	}
	base, err := enrich.BaseURL(EnvBaseURL, "")
	if err != nil {
		return nil, err
	}
	if _, err := snapshot(); err != nil {
		return nil, err
	}

	fonti := make([]Fonte, len(provider))
	elenchi := make([]*elenco, len(provider))
	var wg sync.WaitGroup
	for i, p := range provider {
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			elenchi[i], fonti[i] = elencoDi(ctx, base, p, ttl, o.SoloSnapshot)
		}(i, p)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nuovoIndice(elenchi, fonti), nil
}

// elencoDi applica cache, download e ripieghi per un provider.
func elencoDi(ctx context.Context, base, p string, ttl time.Duration, soloSnap bool) (*elenco, Fonte) {
	s, _ := snapshot()
	daSnapshot := func(avviso string) (*elenco, Fonte) {
		e := s[p]
		if e == nil {
			e = &elenco{}
		}
		return e, Fonte{Provider: p, Origine: OrigineSnapshot, Versione: e.versione, Letto: e.letto, Intervalli: len(e.intervalli), Avviso: avviso}
	}
	if soloSnap {
		return daSnapshot("")
	}

	muCache.Lock()
	c := cache[p]
	muCache.Unlock()
	if c != nil && adesso().Sub(c.letto) < ttl {
		return c, Fonte{Provider: p, Origine: OrigineCache, Versione: c.versione, Letto: c.letto, Intervalli: len(c.intervalli)}
	}

	nuovo, err := scarica(ctx, base, p)
	if err != nil {
		if c != nil && adesso().Sub(c.letto) < vecchiaMax {
			return c, Fonte{Provider: p, Origine: OrigineCache, Versione: c.versione, Letto: c.letto, Intervalli: len(c.intervalli),
				Avviso: fmt.Sprintf("elenco %s non aggiornato (%v): uso la copia del %s", p, err, c.letto.UTC().Format(time.RFC3339))}
		}
		return daSnapshot(fmt.Sprintf("elenco %s non scaricabile (%v): uso lo snapshot embedded", p, err))
	}
	muCache.Lock()
	cache[p] = nuovo
	muCache.Unlock()
	return nuovo, Fonte{Provider: p, Origine: OrigineRete, Versione: nuovo.versione, Letto: nuovo.letto, Intervalli: len(nuovo.intervalli)}
}

// Azzera dimentica la cache (per i test).
func Azzera() {
	muCache.Lock()
	cache = map[string]*elenco{}
	muCache.Unlock()
}
