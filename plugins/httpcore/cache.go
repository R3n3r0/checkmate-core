package httpcore

import (
	"container/list"
	"context"
	"net/http"
	"strings"
	"sync"
)

// RunCache e' una cache LRU limitata (per numero di voci e per byte di corpo)
// valida per la durata di una run. Memoizza le GET uguali cosi' che piu'
// controlli sulla stessa URL non la scarichino piu' volte. E' sicura per l'uso
// concorrente e condivisibile fra client.
type RunCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int64
	byteTot    int64
	ordine     *list.List               // fronte = piu' recente.
	indice     map[string]*list.Element // chiave -> elemento in ordine.
}

type voceCache struct {
	chiave string
	resp   *Response
	byte   int64
}

// NewRunCache crea una cache con i limiti indicati (<= 0 = illimitato su quel
// versante).
func NewRunCache(maxEntries int, maxBytes int64) *RunCache {
	return &RunCache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		ordine:     list.New(),
		indice:     make(map[string]*list.Element),
	}
}

// ChiaveCache compone la chiave di cache da metodo e URL normalizzata, cosi'
// che varianti equivalenti (host maiuscolo, schema implicito) collidano.
func ChiaveCache(method, rawURL string) string {
	norm, err := NormalizzaURL(rawURL, 0)
	if err != nil {
		norm = strings.TrimSpace(rawURL)
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	return m + " " + norm
}

// Do ritorna la risposta memorizzata per chiave, oppure esegue fetch e la
// memorizza. Gli errori non si memorizzano. Una cache nil esegue sempre fetch.
// La *Response restituita e' CONDIVISA fra i chiamanti (Body e' una []byte
// aliasata): va trattata come read-only, mai mutata in loco. Do non usa
// singleflight: due miss concorrenti sulla stessa chiave fanno entrambi fetch
// (nessun dato corrotto, solo un possibile doppio download).
func (rc *RunCache) Do(ctx context.Context, chiave string, fetch func(context.Context) (*Response, error)) (*Response, error) {
	if rc == nil {
		return fetch(ctx)
	}
	if r := rc.get(chiave); r != nil {
		return r, nil
	}
	r, err := fetch(ctx)
	if err != nil {
		return r, err
	}
	if r != nil {
		rc.put(chiave, r)
	}
	return r, nil
}

func (rc *RunCache) get(chiave string) *Response {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	el, ok := rc.indice[chiave]
	if !ok {
		return nil
	}
	rc.ordine.MoveToFront(el)
	return el.Value.(*voceCache).resp
}

func (rc *RunCache) put(chiave string, r *Response) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if el, ok := rc.indice[chiave]; ok {
		v := el.Value.(*voceCache)
		rc.byteTot += r.Byte - v.byte
		v.resp, v.byte = r, r.Byte
		rc.ordine.MoveToFront(el)
		rc.sfolla()
		return
	}
	v := &voceCache{chiave: chiave, resp: r, byte: r.Byte}
	rc.indice[chiave] = rc.ordine.PushFront(v)
	rc.byteTot += r.Byte
	rc.sfolla()
}

// sfolla rimuove le voci meno recenti finche' si rientra nei limiti. Va
// chiamata col mutex preso. Non svuota mai l'ultima voce rimasta.
func (rc *RunCache) sfolla() {
	for rc.ordine.Len() > 1 {
		troppeVoci := rc.maxEntries > 0 && rc.ordine.Len() > rc.maxEntries
		troppiByte := rc.maxBytes > 0 && rc.byteTot > rc.maxBytes
		if !troppeVoci && !troppiByte {
			return
		}
		el := rc.ordine.Back()
		v := el.Value.(*voceCache)
		rc.ordine.Remove(el)
		delete(rc.indice, v.chiave)
		rc.byteTot -= v.byte
	}
}
