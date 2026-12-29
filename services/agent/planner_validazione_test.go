package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// Con l'ingaggio assente (nessun run, o run senza IngaggioID) il planner NON si
// attiva: comportamento identico a prima dell'orchestrazione.
func TestPlannerSenzaIngaggioNonSiAttiva(t *testing.T) {
	mod := &modelloPiano{risposta: `{"compiti":[]}`}
	p := nuovoPlanner(t, mod)
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}})

	// Nessun run.
	_, err := p.Execute(context.Background(), IDPlanner, plugincontract.Input{Config: cfg, NetScope: scopeIngaggio()})
	assert.ErrorIs(t, err, errPlannerSenzaIngaggio)

	// Run senza ingaggio (IngaggioID 0).
	ctx := runctx.ConRun(context.Background(), runctx.Nuovo(1, 1, nil))
	_, err = p.Execute(ctx, IDPlanner, plugincontract.Input{Config: cfg, NetScope: scopeIngaggio()})
	assert.ErrorIs(t, err, errPlannerSenzaIngaggio)

	assert.Equal(t, 0, mod.chiamate, "il planner non chiama il modello senza ingaggio")
}

// Un ID diverso dal planner è delegato al registry decorato: comportamento
// invariato per gli altri nodi.
func TestPlannerDelegaAltroID(t *testing.T) {
	mod := &modelloPiano{risposta: `{}`}
	p := nuovoPlanner(t, mod)
	m, ok := p.ManifestOf(idReconTLS)
	assert.True(t, ok)
	assert.Equal(t, "tls-check", m.Name)
	// Il planner compare nell'elenco.
	m2, ok := p.ManifestOf(IDPlanner)
	require.True(t, ok)
	assert.Equal(t, NomePlanner, m2.Name)
}

// Budget: il piano è troncato al tetto di task e il tetto delle Generate è uno.
func TestPlannerBudgetRispettato(t *testing.T) {
	// Il modello propone cinque task; il tetto è due.
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"tls-check@subprocess","obiettivo":"a","bersaglio":"example.com"},
		{"strumento":"tls-check@subprocess","obiettivo":"b","bersaglio":"a.example.com"},
		{"strumento":"tls-check@subprocess","obiettivo":"c","bersaglio":"b.example.com"},
		{"strumento":"tls-check@subprocess","obiettivo":"d","bersaglio":"c.example.com"},
		{"strumento":"tls-check@subprocess","obiettivo":"e","bersaglio":"d.example.com"}
	]}`}
	p := nuovoPlanner(t, mod)
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}, "max_task": 2})
	out, err := p.Execute(contestoIngaggio("rosso"), IDPlanner, plugincontract.Input{Config: cfg, NetScope: scopeIngaggio()})
	require.NoError(t, err)
	pi := leggiPiano(t, out)
	assert.Len(t, pi.Compiti, 2, "piano troncato al tetto di task")
	assert.True(t, pi.Troncato)

	// Una seconda Generate è un errore: ReWOO non ri-ragiona.
	st := &statoPlanner{generate: 1}
	mb := &modelloPlannerABudget{inner: mod, st: st}
	_, err = mb.Generate(context.Background(), nil)
	assert.ErrorIs(t, err, errBudgetPlanner)
}

// L'anteprima della policy sul task passa con l'origine dedicata del planner:
// una regola che nega a origine "planner" si riflette nella decisione prevista.
func TestPlannerAnteprimaPolicyOriginePlanner(t *testing.T) {
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"tls-check@subprocess","obiettivo":"a","bersaglio":"example.com"}
	]}`}
	p := nuovoPlanner(t, mod)
	p.regole = func() *policy.Insieme {
		return policy.Nuovo(policy.Regola{ID: "db:9", Nome: "niente-dal-planner", Team: "*", Origine: policy.OrigineDB,
			Origini: []string{policy.OriginePlanner}, Effetti: []string{"net:public"}, Esito: policy.EsitoApprovazione})
	}
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}})
	out, err := p.Execute(contestoIngaggio("rosso"), IDPlanner, plugincontract.Input{Config: cfg, NetScope: scopeIngaggio()})
	require.NoError(t, err)
	pi := leggiPiano(t, out)
	require.Len(t, pi.Compiti, 1)
	require.NotNil(t, pi.Compiti[0].Policy)
	assert.Equal(t, "approvazione", pi.Compiti[0].Policy.Esito)
	assert.Equal(t, "db:9", pi.Compiti[0].Policy.Regola)
}

// Validazione della config: recon rifiuta llm/alert; offensive rifiuta un
// plugin benigno; un plugin in tutte e due le liste è rifiutato; perimetro
// fail-closed senza NetScope.
func TestPlannerConfigValidazione(t *testing.T) {
	p := nuovoPlanner(t, &modelloPiano{risposta: `{}`})

	// recon con un plugin alert.
	err := p.ValidaConfig(IDPlanner, cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idAlertp}}))
	assert.ErrorContains(t, err, "scan, webappscan e healthcheck")

	// recon con un nodo llm.
	err = p.ValidaConfig(IDPlanner, cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idLLMp}}))
	assert.ErrorContains(t, err, "llm")

	// offensive con un plugin benigno (scan senza intrusive/approvazione).
	err = p.ValidaConfig(IDPlanner, cfgPlanner(t, map[string]any{"objective": "x", "offensive_tools": []string{idReconTLS}}))
	assert.ErrorContains(t, err, "non è un'azione offensiva")

	// lo stesso plugin in tutte e due le liste.
	err = p.ValidaConfig(IDPlanner, cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idOffMCP}, "offensive_tools": []string{idOffMCP}}))
	assert.ErrorContains(t, err, "una sola natura")

	// offensive valido.
	err = p.ValidaConfig(IDPlanner, cfgPlanner(t, map[string]any{"objective": "x", "offensive_tools": []string{idOffMCP}}))
	assert.NoError(t, err)

	// Senza NetScope il perimetro dell'ingaggio non arriva: fail-closed.
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}})
	_, err = p.Execute(contestoIngaggio("rosso"), IDPlanner, plugincontract.Input{Config: cfg})
	assert.ErrorContains(t, err, "perimetro non è disponibile")
}

// Un bersaglio fuori dal perimetro dell'ingaggio viene ignorato sul task, con un
// avviso: il planner non pianifica fuori perimetro.
func TestPlannerBersaglioFuoriPerimetroIgnorato(t *testing.T) {
	mod := &modelloPiano{risposta: `{"compiti":[
		{"strumento":"tls-check@subprocess","obiettivo":"a","bersaglio":"evil.com"}
	]}`}
	p := nuovoPlanner(t, mod)
	cfg := cfgPlanner(t, map[string]any{"objective": "x", "recon_tools": []string{idReconTLS}})
	out, err := p.Execute(contestoIngaggio("rosso"), IDPlanner, plugincontract.Input{Config: cfg, NetScope: scopeIngaggio()})
	require.NoError(t, err)
	pi := leggiPiano(t, out)
	require.Len(t, pi.Compiti, 1)
	assert.Empty(t, pi.Compiti[0].Bersaglio, "il bersaglio fuori perimetro è scartato")
	require.NotEmpty(t, pi.Avvisi)
	assert.Contains(t, strings.Join(pi.Avvisi, " "), "fuori dal perimetro")
}
