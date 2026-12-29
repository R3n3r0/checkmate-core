package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// Finti per i test: un registry di plugin con manifest veri (schemi copiati
// da tls-check, http-headers, dns-mail) ed esecuzioni scritte dal test, e un
// ChatModel che segue un copione invece di chiamare un provider.

const (
	idTLS     = "tls-check@subprocess"
	idHeaders = "http-headers@subprocess"
	idDNS     = "dns-mail@subprocess"
	idLLM     = "llm-router@subprocess"
	idAlert   = "notify@subprocess"
	idCSV     = "csv@subprocess"
	idKEV     = "kev-check@subprocess"
)

var manifestFinti = map[string]plugincontract.Manifest{
	idTLS: {Name: "tls-check", APIVersion: 1, Category: plugincontract.CategoryScan, Description: "Verifica TLS.",
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{
			"host":{"type":"string","title":"Host","description":"Hostname, IP o URL"},
			"host_path":{"type":"string"},
			"port":{"type":"integer","default":443,"minimum":1,"maximum":65535},
			"sni":{"type":"string"},
			"timeout_ms":{"type":"integer","maximum":120000}}}`),
		Outputs: []plugincontract.Port{{Name: "result", Type: "tlsresult"}, {Name: "findings", Type: "findings"}}},
	idHeaders: {Name: "http-headers", APIVersion: 1, Category: plugincontract.CategoryWebAppScan, Description: "Header di sicurezza HTTP.",
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{
			"url":{"type":"string","title":"URL"},
			"url_path":{"type":"string"},
			"follow_redirects":{"type":"boolean","default":true}}}`),
		Outputs: []plugincontract.Port{{Name: "result", Type: "headersresult"}, {Name: "findings", Type: "findings"}}},
	idDNS: {Name: "dns-mail", APIVersion: 1, Category: plugincontract.CategoryScan, Description: "DNS per la posta.",
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{
			"domain":{"type":"string"},"domain_path":{"type":"string"},
			"resolver":{"type":"string"},"timeout_ms":{"type":"integer"}}}`),
		Outputs: []plugincontract.Port{{Name: "findings", Type: "findings"}}},
	idLLM:   {Name: "llm-router", APIVersion: 1, Category: plugincontract.CategoryLLM, ConfigSchema: json.RawMessage(`{"type":"object","properties":{"model":{"type":"string"}}}`)},
	idAlert: {Name: "notify", APIVersion: 1, Category: plugincontract.CategoryAlert, ConfigSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)},
	idCSV:   {Name: "csv", APIVersion: 1, Category: plugincontract.CategoryTransform, ConfigSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}}}`)},
	idKEV:   {Name: "kev-check", APIVersion: 1, Category: plugincontract.CategoryScan, ConfigSchema: json.RawMessage(`{"type":"object","properties":{"severity":{"type":"string"},"api_key_env":{"type":"string"}}}`)},
}

// chiamataPlugin è una chiamata ricevuta dal registry finto.
type chiamataPlugin struct {
	ID     string
	Config map[string]any
}

// registroFinto implementa Registro.
type registroFinto struct {
	mu       sync.Mutex
	chiamate []chiamataPlugin
	// esegui risponde alle chiamate; nil = finding vuoti.
	esegui func(ctx context.Context, id string, cfg map[string]any) (plugincontract.Output, error)
}

func (r *registroFinto) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	if _, ok := manifestFinti[id]; !ok {
		return plugincontract.Output{}, fmt.Errorf("plugin %q non trovato", id)
	}
	var cfg map[string]any
	_ = json.Unmarshal(in.Config, &cfg)
	r.mu.Lock()
	r.chiamate = append(r.chiamate, chiamataPlugin{ID: id, Config: cfg})
	r.mu.Unlock()
	if r.esegui != nil {
		return r.esegui(ctx, id, cfg)
	}
	return plugincontract.Output{Data: map[string]any{"findings": []any{}}}, nil
}

func (r *registroFinto) ManifestOf(id string) (plugincontract.Manifest, bool) {
	m, ok := manifestFinti[id]
	return m, ok
}

func (r *registroFinto) Get(id string) (pluginhost.Entry, bool) {
	m, ok := manifestFinti[id]
	if !ok {
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: m.Name, Runtime: pluginhost.RuntimeSubprocess, Manifest: m}, true
}

func (r *registroFinto) List() []pluginhost.Entry {
	var out []pluginhost.Entry
	for id := range manifestFinti {
		e, _ := r.Get(id)
		out = append(out, e)
	}
	return out
}

func (r *registroFinto) elenco() []chiamataPlugin {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]chiamataPlugin(nil), r.chiamate...)
}
