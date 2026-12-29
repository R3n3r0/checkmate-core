package conoscenza

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go-va-continous-scanner/services/settings"
)

// Gli embeddings si calcolano via un endpoint OpenAI-compatibile PRIVATO
// (POST /embeddings), riusando il client SSRF-safe di settings
// (settings.ClientHTTP): netguard blocca metadata e link-local, e con un
// endpoint http la destinazione deve essere loopback o rete privata. Endpoint,
// modello e chiave li sceglie solo l'amministratore (Config), mai la config del
// nodo — come per l'LLM dell'agente.
const (
	// timeoutEmbeddings limita ogni richiesta HTTP all'endpoint.
	timeoutEmbeddings = 2 * time.Minute
	// maxCorpoRisposta è il tetto del body letto dall'endpoint.
	maxCorpoRisposta = 8 << 20
	// maxTestoIndicizzato è la lunghezza massima del testo sanitizzato che si
	// indicizza o si cerca: oltre si tronca. Tiene a bada il costo e le righe.
	maxTestoIndicizzato = 4000
)

// Config è la configurazione dell'endpoint di embeddings, dalle impostazioni
// admin. Endpoint vuoto = vettoriale OFF: il layer è un no-op (fail-open).
type Config struct {
	// Endpoint è il base URL OpenAI-compatibile, privato (es.
	// http://embeddings.interno:8080/v1). Vuoto = vettoriale spento.
	Endpoint string
	// APIKey è la chiave dell'endpoint (facoltativa per un endpoint locale).
	// Non va mai serializzata né messa in log.
	APIKey string
	// Modello è il modello di embeddings (es. text-embedding-3-small). Entra
	// nella VersioneModello dei vettori: modelli diversi non sono confrontabili.
	Modello string
	// AllowHTTP ammette un endpoint http (solo verso loopback o rete privata),
	// come allow_http dell'LLM.
	AllowHTTP bool
}

// Attivo dice se il vettoriale è configurato (c'è un endpoint di embeddings).
func (c Config) Attivo() bool { return strings.TrimSpace(c.Endpoint) != "" }

// VersioneModello è l'etichetta del modello salvata nei vettori.
func (c Config) VersioneModello() string {
	m := strings.TrimSpace(c.Modello)
	if m == "" {
		return "sconosciuto"
	}
	return m
}

// SorgenteConfig risolve la Config dalle impostazioni admin al momento
// dell'uso (la chiave decifrata compresa). La fornisce il wiring; a vettoriale
// spento torna una Config con Endpoint vuoto.
type SorgenteConfig func(ctx context.Context) (Config, error)

// Embedder calcola gli embedding di uno o più testi.
type Embedder interface {
	// Embedding torna un vettore per ogni testo, nello stesso ordine.
	Embedding(ctx context.Context, testi []string) ([][]float32, error)
	// Versione identifica il modello che produce i vettori.
	Versione() string
}

// clientEmbeddings parla con l'endpoint di embeddings riusando il client
// SSRF-safe di settings.
type clientEmbeddings struct {
	cfg      settings.Risolta
	client   *http.Client
	versione string
}

// nuovoClientEmbeddings costruisce l'Embedder dall'endpoint di Config,
// normalizzando e validando il base URL (SSRF-safe come l'LLM). Torna errore
// se l'endpoint non è valido.
func nuovoClientEmbeddings(cfg Config) (*clientEmbeddings, error) {
	base, err := settings.ValidaBaseURL(cfg.Endpoint, cfg.AllowHTTP)
	if err != nil {
		return nil, fmt.Errorf("endpoint di embeddings: %w", err)
	}
	return &clientEmbeddings{
		cfg:      settings.Risolta{BaseURL: base, APIKey: cfg.APIKey, Model: cfg.Modello, AllowHTTP: cfg.AllowHTTP},
		client:   settings.ClientHTTP(base, timeoutEmbeddings),
		versione: cfg.VersioneModello(),
	}, nil
}

func (c *clientEmbeddings) Versione() string { return c.versione }

// Embedding chiama POST {base}/embeddings con il modello e i testi. Gli errori
// non contengono né la chiave né la URL completa dell'endpoint.
func (c *clientEmbeddings) Embedding(ctx context.Context, testi []string) ([][]float32, error) {
	if len(testi) == 0 {
		return nil, nil
	}
	corpo := map[string]any{"model": c.cfg.Model, "input": testi}
	raw, err := json.Marshal(corpo)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/embeddings", bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("richiesta all'endpoint di embeddings non valida")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// L'errore di net/http riporta la URL: resta fuori dal messaggio.
		return nil, errors.New("endpoint di embeddings non raggiungibile")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpoRisposta+1))
	if err != nil {
		return nil, errors.New("lettura della risposta dell'endpoint di embeddings fallita")
	}
	if len(body) > maxCorpoRisposta {
		return nil, fmt.Errorf("risposta dell'endpoint di embeddings oltre %d MiB", maxCorpoRisposta>>20)
	}
	if resp.StatusCode != http.StatusOK {
		msg := settings.Ripulisci(settings.MessaggioErrore(body), c.cfg.APIKey)
		if msg == "" {
			return nil, fmt.Errorf("l'endpoint di embeddings ha risposto HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("l'endpoint di embeddings ha risposto HTTP %d: %s", resp.StatusCode, msg)
	}
	var out struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
			Index     int       `json:"index"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("risposta dell'endpoint di embeddings illeggibile")
	}
	if len(out.Data) != len(testi) {
		return nil, fmt.Errorf("l'endpoint di embeddings ha reso %d vettori per %d testi", len(out.Data), len(testi))
	}
	// L'ordine dei vettori segue "index"; molti endpoint lo rispettano già, ma
	// non ci si fida: si rimette in ordine.
	vettori := make([][]float32, len(testi))
	for _, d := range out.Data {
		if d.Index < 0 || d.Index >= len(vettori) {
			return nil, errors.New("l'endpoint di embeddings ha reso un indice fuori intervallo")
		}
		vettori[d.Index] = d.Embedding
	}
	for i, v := range vettori {
		if len(v) == 0 {
			return nil, fmt.Errorf("l'endpoint di embeddings non ha reso il vettore del testo %d", i)
		}
	}
	return vettori, nil
}
