package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/flow/agent/react"
	"github.com/cloudwego/eino/schema"
)

// esegui è l'esecuzione del nodo agente.
func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cv, err := parseConfig(in.Config, e.manifestStrumento)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// Con un run legato a un ingaggio la fonte autorevole dei target è il
	// perimetro approvato dell'ingaggio, non la sola config (§1.7): il
	// perimetro dell'agente si restringe al suo tetto.
	if err := e.limitaPerimetroAllIngaggio(ctx, cv, in.NetScope); err != nil {
		return plugincontract.Output{}, err
	}
	inizio := time.Now()
	ctx, cancel := context.WithTimeout(ctx, cv.timeout)
	defer cancel()

	base, endpoint, nomeModello, err := e.NuovoModello(ctx, cv.Model)
	if err != nil {
		return plugincontract.Output{}, err
	}

	st := &stato{cfg: cv, nonce: nuovoNonce(), copertura: map[string]map[string]bool{}}
	strumenti := make([]tool.BaseTool, 0, len(cv.strumenti))
	nomi := map[string]bool{}
	for _, s := range cv.strumenti {
		nome := nomeTool(s.PluginID, nomi)
		strumenti = append(strumenti, &strumento{nome: nome, sv: s, e: e, st: st})
	}

	ag, err := react.NewAgent(ctx, &react.AgentConfig{
		ToolCallingModel: &modelloABudget{inner: base, st: st},
		ToolsConfig: compose.ToolsNodeConfig{
			Tools: strumenti,
			// In sequenza: i contatori e la traccia restano nell'ordine in
			// cui il modello ha chiesto le chiamate, e i bersagli non
			// ricevono una raffica parallela.
			ExecuteSequentially: true,
			UnknownToolsHandler: func(_ context.Context, name, _ string) (string, error) {
				return fmt.Sprintf("ERRORE: lo strumento %q non esiste. Usa solo gli strumenti elencati.", name), nil
			},
		},
		// Il tetto vero ai passi è in modelloABudget; questo è solo il
		// paracadute del grafo (un passo del modello e uno degli strumenti
		// per giro, più margine).
		MaxStep: 2*cv.MaxSteps + 4,
	})
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("agente: costruzione fallita: %w", err)
	}

	system, user := prompt(cv, st.nonce, in.Data["data"])
	finale, runErr := ag.Generate(ctx, []*schema.Message{schema.SystemMessage(system), schema.UserMessage(user)})

	var report string
	st.mu.Lock()
	fine := st.fine
	st.mu.Unlock()
	switch {
	case runErr == nil:
		fine = FineCompletato
		if finale != nil {
			report = finale.Content
		}
	case fine == FineMaxSteps:
		report = e.sintesi(ctx, base, st)
	case ctx.Err() != nil:
		fine = FineTimeout
	default:
		fine = FineErroreModello
	}
	if fine == FineTimeout || fine == FineErroreModello {
		st.mu.Lock()
		nessunPasso := len(st.passi) == 0
		st.mu.Unlock()
		if nessunPasso {
			// Nulla di fatto: l'errore è più utile di un report vuoto, e un
			// nodo fallito non tocca i finding.
			if fine == FineTimeout {
				return plugincontract.Output{}, fmt.Errorf("agente: timeout complessivo (%s) superato prima di qualunque chiamata agli strumenti", cv.timeout)
			}
			return plugincontract.Output{}, fmt.Errorf("agente: chiamata al modello fallita: %s", tronca(runErr.Error(), maxErrore))
		}
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	st.fine = fine
	tr := &Traccia{
		Objective: cv.Objective, Provider: ProviderOpenAI, Endpoint: endpoint, Model: nomeModello,
		Targets: cv.perimetro.Voci(), Steps: st.passi,
		ModelCalls: st.modello, ToolCalls: st.chiamate, Stopped: fine,
		DurationMs: time.Since(inizio).Milliseconds(),
	}
	for _, s := range cv.strumenti {
		tr.Tools = append(tr.Tools, s.PluginID)
	}
	for _, p := range st.passi {
		switch p.Status {
		case EsitoRifiutato, EsitoLimite:
			tr.Rejected++
		case EsitoErrore:
			tr.Errors++
		}
	}
	switch fine {
	case FineTimeout:
		tr.Warnings = append(tr.Warnings, fmt.Sprintf("timeout complessivo (%s) superato: il report è generato dal sistema, non dal modello", cv.timeout))
	case FineErroreModello:
		tr.Warnings = append(tr.Warnings, "il modello ha restituito un errore: "+tronca(runErr.Error(), maxErrore))
	case FineMaxSteps:
		tr.Warnings = append(tr.Warnings, fmt.Sprintf("raggiunto max_steps (%d): sintesi chiesta senza strumenti", cv.MaxSteps))
	}
	if strings.TrimSpace(report) == "" {
		report = reportDiRiserva(tr)
	}
	report = tronca(report, maxReport)

	raccolti := findings.Collect(st.usciteOK)
	tr.Findings = len(raccolti.Findings)
	tr.Coverage = st.coperturaLocked()
	lista := plugincontract.FindingsData(raccolti.Findings)

	out := plugincontract.Output{Data: map[string]any{PortReport: report}}
	if tr.Coverage.Complete {
		tr.FindingPort = plugincontract.FindingsPort
		out.Data[plugincontract.FindingsPort] = lista
	} else {
		tr.FindingPort = PortAgentFindings
		out.Data[PortAgentFindings] = lista
		tr.Warnings = append(tr.Warnings, fmt.Sprintf(
			"copertura incompleta (%d coppie strumento × destinazione non guardate): i finding escono su %s e l'host non li prende in carico, per non risolvere quelli che un altro run aveva visto con strumenti che stavolta l'agente non ha chiamato",
			len(tr.Coverage.Missing), PortAgentFindings))
	}
	out.Data[PortResult] = comeJSON(tr)
	render, _ := json.Marshal(map[string]any{"text": report})
	out.Render = render

	logger.LogInfo(fmt.Sprintf("agente: %s, %d passi del modello, %d chiamate agli strumenti (%d rifiutate, %d in errore), %d finding su %q, %s",
		fine, tr.ModelCalls, tr.ToolCalls, tr.Rejected, tr.Errors, tr.Findings, tr.FindingPort, time.Duration(tr.DurationMs)*time.Millisecond))
	for _, w := range tr.Warnings {
		logger.LogInfo("agente: " + w)
	}
	return out, nil
}

// coperturaLocked calcola la copertura: completa se ogni strumento ammesso
// ha guardato (chiamata riuscita con l'uscita findings) ogni voce del
// perimetro. Una wildcard o una rete non si coprono mai.
func (st *stato) coperturaLocked() Copertura {
	c := Copertura{Complete: true}
	for _, s := range st.cfg.strumenti {
		for _, v := range st.cfg.perimetro.voci {
			if st.cfg.perimetro.voceCopribile(v) && st.copertura[s.PluginID][v] {
				continue
			}
			c.Complete = false
			c.Missing = append(c.Missing, s.PluginID+" → "+v)
		}
	}
	return c
}
