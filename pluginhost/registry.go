package pluginhost

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"slices"
	"sort"
	"sync"
)

// Registry tiene i plugin caricati ed è thread-safe. In questa prima fetta è
// in-memory e popolato dal disco all'avvio; la persistenza su DB (registry
// installabile) e il modello Workflow/Node/Edge arrivano nella fetta successiva.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]*Entry
	// alCambio sono le funzioni da chiamare dopo che un plugin è entrato o
	// uscito dal registry (vedi AlCambio).
	alCambio []func()
}

// AlCambio registra f, che il registry chiama dopo ogni Register riuscito
// e ogni Unregister di un plugin presente, fuori dal lock: f può leggere il
// registry. Serve a chi tiene qualcosa ricavato dai manifest, come
// l'elenco dei nodi che leggono i dati di tutti (services/accesso), che
// deve seguire installazioni e rimozioni.
func (r *Registry) AlCambio(f func()) {
	r.mu.Lock()
	r.alCambio = append(r.alCambio, f)
	r.mu.Unlock()
}

// avvisa chiama le funzioni di AlCambio. Va chiamata senza il lock.
func (r *Registry) avvisa() {
	r.mu.RLock()
	fs := slices.Clone(r.alCambio)
	r.mu.RUnlock()
	for _, f := range fs {
		f()
	}
}

func NewRegistry() *Registry {
	return &Registry{entries: map[string]*Entry{}}
}

func entryID(name string, rt Runtime) string {
	return fmt.Sprintf("%s@%s", name, rt)
}

// Register inserisce un runner già caricato nel registry.
func (r *Registry) Register(runner Runner) (*Entry, error) {
	return r.RegisterBinario(runner, Binario{})
}

// RegisterBinario è Register per un plugin installato, con il suo binario
// e le capability concesse (Entry.Binario).
func (r *Registry) RegisterBinario(runner Runner, b Binario) (*Entry, error) {
	// Esempi e descrizione estesa vengono dal plugin: si applicano i limiti
	// prima che finiscano nel registry (e in GET /api/plugins).
	m := SanitizeManifest(runner.Manifest())
	if m.Name == "" {
		return nil, fmt.Errorf("il plugin non ha un nome nel manifest")
	}
	e := &Entry{
		ID:       entryID(m.Name, runner.Runtime()),
		Name:     m.Name,
		Runtime:  runner.Runtime(),
		Manifest: m,
		runner:   runner,
		// Per un subprocess vale l'handshake del primo avvio; Execute
		// richiede al runner a ogni chiamata, perché un riavvio può
		// cambiarlo. PLUGIN_NETGUARD_PROXY si legge all'avvio dell'host.
		SenzaAmbiti: senzaAmbitiDi(runner) || senzaProxyNetguard(m),
		Binario:     Binario{Checksum: b.Checksum, Capabilities: slices.Clone(b.Capabilities), NetnsMode: b.NetnsMode},
	}
	r.mu.Lock()
	if _, exists := r.entries[e.ID]; exists {
		r.mu.Unlock()
		return nil, fmt.Errorf("plugin %q già registrato", e.ID)
	}
	r.entries[e.ID] = e
	r.mu.Unlock()
	r.avvisa()
	return e, nil
}

// Get ritorna l'entry (con manifest) di un plugin per ID.
func (r *Registry) Get(id string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	if !ok {
		return Entry{}, false
	}
	return *e, true
}

// Has indica se un plugin con quell'ID è già registrato.
// ManifestOf ritorna il manifest del plugin caricato con quell'ID. Serve a chi
// deve conoscere le proprieta' dichiarate da un plugin senza eseguirlo, come
// l'engine del flow quando cerca i nodi che aggregano le iterazioni.
func (r *Registry) ManifestOf(id string) (plugincontract.Manifest, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	if !ok {
		return plugincontract.Manifest{}, false
	}
	return e.Manifest, true
}

func (r *Registry) Has(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.entries[id]
	return ok
}

// Unregister rimuove un plugin dal registry chiudendone il runner. No-op se
// l'ID non esiste.
func (r *Registry) Unregister(id string) {
	r.mu.Lock()
	e, ok := r.entries[id]
	if ok {
		_ = e.runner.Close()
		delete(r.entries, id)
	}
	r.mu.Unlock()
	if ok {
		r.avvisa()
	}
}

// List ritorna gli entry ordinati per ID (utile per output deterministico).
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ChiamateParallele dice all'engine del flow quante chiamate allo stesso
// plugin possono essere in corso insieme. Un subprocess serve una richiesta
// alla volta (vedi SubprocessRunner.turno): 1, così l'engine fa la coda prima
// di far partire il timeout del nodo. Un .so gira nel processo dell'host e
// deve reggere chiamate concorrenti: nessun limite (0). Un plugin sconosciuto
// vale 1, la scelta prudente.
func (r *Registry) ChiamateParallele(id string) int {
	r.mu.RLock()
	e, ok := r.entries[id]
	r.mu.RUnlock()
	if ok && e.Runtime == RuntimeSo {
		return 0
	}
	return 1
}

// Close termina tutti i runner (es. allo shutdown dell'host).
func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		_ = e.runner.Close()
	}
	r.entries = map[string]*Entry{}
}
