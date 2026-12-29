package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/conoscenza"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// Finti del planner, isolati da quelli del worker: un registry con uno
// strumento di ricognizione (scan) e uno offensivo (intrusive + porta che
// richiede approvazione), più un modello che restituisce un piano JSON e conta
// le chiamate, e una memoria finta della conoscenza.

const (
	idReconTLS   = "tls-check@subprocess"
	idOffMCP     = "mcp-audit@subprocess"
	idOffBrowser = "browser-crawl@subprocess"
	idLLMp       = "llm-router@subprocess"
	idAlertp     = "notify@subprocess"
)

var manifestPlannerFinti = map[string]plugincontract.Manifest{
	idReconTLS: {Name: "tls-check", APIVersion: 1, Category: plugincontract.CategoryScan, Description: "Verifica TLS."},
	idOffMCP: {Name: "mcp-audit", APIVersion: 1, Category: plugincontract.CategoryWebAppScan, Description: "Audit di server MCP.",
		Effects: []plugincontract.Effect{plugincontract.EffectIntrusive, plugincontract.EffectNetPublic},
		Inputs:  []plugincontract.Port{{Name: "gate", Type: plugincontract.TypeAny, RequiresApproval: true}}},
	idOffBrowser: {Name: "browser-crawl", APIVersion: 1, Category: plugincontract.CategoryWebAppScan, Description: "Crawl autenticato.",
		Effects: []plugincontract.Effect{plugincontract.EffectIntrusive}},
	idLLMp:   {Name: "llm-router", APIVersion: 1, Category: plugincontract.CategoryLLM},
	idAlertp: {Name: "notify", APIVersion: 1, Category: plugincontract.CategoryAlert},
}

// registroPlanner implementa Registro per i test del planner.
type registroPlanner struct{}

func (registroPlanner) Execute(context.Context, string, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, nil
}
func (registroPlanner) ManifestOf(id string) (plugincontract.Manifest, bool) {
	m, ok := manifestPlannerFinti[id]
	return m, ok
}
func (registroPlanner) Get(id string) (pluginhost.Entry, bool) {
	m, ok := manifestPlannerFinti[id]
	if !ok {
		return pluginhost.Entry{}, false
	}
	return pluginhost.Entry{ID: id, Name: m.Name, Runtime: pluginhost.RuntimeSubprocess, Manifest: m}, true
}
func (registroPlanner) List() []pluginhost.Entry {
	var out []pluginhost.Entry
	for id := range manifestPlannerFinti {
		e, _ := registroPlanner{}.Get(id)
		out = append(out, e)
	}
	return out
}

// modelloPiano è un model che restituisce sempre lo stesso piano JSON e conta
// le Generate e i messaggi visti (per controllare i delimitatori del prompt).
type modelloPiano struct {
	risposta string
	chiamate int
	visti    [][]*schema.Message
}

func (m *modelloPiano) Generate(_ context.Context, in []*schema.Message, _ ...model.Option) (*schema.Message, error) {
	m.chiamate++
	m.visti = append(m.visti, in)
	return schema.AssistantMessage(m.risposta, nil), nil
}
func (m *modelloPiano) Stream(context.Context, []*schema.Message, ...model.Option) (*schema.StreamReader[*schema.Message], error) {
	return nil, assert.AnError
}
func (m *modelloPiano) WithTools([]*schema.ToolInfo) (model.ToolCallingChatModel, error) {
	return m, nil
}

// memoriaFinta implementa Memoria.
type memoriaFinta struct {
	attiva bool
	res    []conoscenza.Risultato
	filtri conoscenza.Filtri // l'ultimo filtro visto
}

func (m *memoriaFinta) Attivo() bool { return m.attiva }
func (m *memoriaFinta) Cerca(_ context.Context, _ string, f conoscenza.Filtri, _ int) ([]conoscenza.Risultato, error) {
	m.filtri = f
	return m.res, nil
}

// ingaggioFinto implementa FonteIngaggio.
type ingaggioFinto struct{ d DettagliIngaggio }

func (i ingaggioFinto) DescrizioneIngaggio(uint) (DettagliIngaggio, error) { return i.d, nil }

// nuovoPlanner prepara un Pianificatore con registry e modello finti.
func nuovoPlanner(t *testing.T, mod *modelloPiano) *Pianificatore {
	t.Helper()
	logger.InitLogger()
	p := NuovoPianificatore(registroPlanner{})
	p.NuovoModello = func(context.Context, string) (model.ToolCallingChatModel, string, string, error) {
		return mod, "finto", "copione", nil
	}
	return p
}

// contestoIngaggio è il contesto di un nodo planner (ID 5) di un run del team,
// legato all'ingaggio 42 rev 3.
func contestoIngaggio(team string) context.Context {
	rc := runctx.Nuovo(7, 3, nil)
	rc.Team = team
	rc.IngaggioID = 42
	rc.IngaggioVersione = 3
	rc.Lancio = runctx.Lancio{
		Soggetto:         policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna", Ruolo: "operator", Team: team, PerTeam: true},
		Origine:          policy.OrigineManuale,
		IngaggioID:       42,
		IngaggioVersione: 3,
	}
	ctx := runctx.ConRun(context.Background(), rc)
	return runctx.ConNodo(ctx, runctx.Nodo{ID: 5})
}

// scopeIngaggio è il perimetro dell'ingaggio portato in Input.NetScope.
func scopeIngaggio() *plugincontract.NetScope {
	return &plugincontract.NetScope{Mode: "applica", Targets: []string{"example.com", "*.example.com", "203.0.113.0/24"}}
}

func cfgPlanner(t *testing.T, cfg map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(cfg)
	require.NoError(t, err)
	return b
}

// leggiPiano decodifica l'uscita plan.
func leggiPiano(t *testing.T, out plugincontract.Output) Piano {
	t.Helper()
	b, _ := json.Marshal(out.Data[PortPiano])
	var pi Piano
	require.NoError(t, json.Unmarshal(b, &pi))
	return pi
}
