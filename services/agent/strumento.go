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
	"github.com/cloudwego/eino/schema"
	"github.com/eino-contrib/jsonschema"
)

// strumento è un plugin esposto al modello come tool Eino.
type strumento struct {
	nome string
	sv   strumentoValido
	e    *Executor
	st   *stato
}

func (s *strumento) Info(_ context.Context) (*schema.ToolInfo, error) {
	raw, err := json.Marshal(s.sv.Schema)
	if err != nil {
		return nil, err
	}
	js := &jsonschema.Schema{}
	if err := json.Unmarshal(raw, js); err != nil {
		return nil, fmt.Errorf("schema di %s: %w", s.sv.PluginID, err)
	}
	desc := strings.TrimSpace(s.sv.Manifest.Description)
	if desc == "" {
		desc = s.sv.Manifest.Name
	}
	desc += fmt.Sprintf(" (plugin %s, categoria %s). Destinazioni ammesse: %s.", s.sv.PluginID, s.sv.Manifest.Category, s.st.cfg.perimetro.Descrizione())
	return &schema.ToolInfo{Name: s.nome, Desc: desc, ParamsOneOf: schema.NewParamsOneOfByJSONSchema(js)}, nil
}

// InvokableRun esegue la chiamata. Non ritorna mai un errore a Eino, che
// fermerebbe l'agente: un rifiuto o un errore del plugin diventano il testo
// che il modello legge, e restano nella traccia.
func (s *strumento) InvokableRun(ctx context.Context, argomenti string, _ ...tool.Option) (string, error) {
	return s.st.chiama(ctx, s, argomenti), nil
}

// chiama verifica ed esegue una chiamata, registrandola nella traccia.
func (st *stato) chiama(ctx context.Context, s *strumento, argomenti string) string {
	st.mu.Lock()
	st.chiamate++
	p := Passo{N: st.chiamate, Tool: s.sv.PluginID, ToolName: s.nome}
	limite := st.chiamate > st.cfg.MaxToolCalls
	st.mu.Unlock()

	registra := func(p Passo) {
		st.mu.Lock()
		st.passi = append(st.passi, p)
		st.mu.Unlock()
	}

	var args map[string]any
	if strings.TrimSpace(argomenti) == "" {
		argomenti = "{}"
	}
	if err := json.Unmarshal([]byte(argomenti), &args); err != nil || args == nil {
		p.Status, p.Error = EsitoRifiutato, "argomenti non in JSON (serve un oggetto)"
		registra(p)
		return "ERRORE: gli argomenti devono essere un oggetto JSON conforme allo schema dello strumento."
	}
	// Le chiavi prendono i nomi dello schema del plugin prima del perimetro,
	// della policy e del plugin (nodo.ChiaviCanoniche): "HOST" o "hoſt"
	// arriverebbero al campo host del plugin senza passare dai controlli.
	canon, err := chiaviCanoniche(args, s.sv.Manifest.ConfigSchema)
	if err != nil {
		p.Args, _ = redigi(args).(map[string]any)
		p.Status, p.Error = EsitoRifiutato, tronca(err.Error(), maxErrore)
		registra(p)
		// Il dettaglio contiene chiavi scritte dal modello: va delimitato.
		return "ERRORE: chiamata rifiutata dal sistema, non eseguita: ogni argomento va scritto una volta sola, con il nome dello schema. Dettaglio:\n" +
			delimita(st.nonce, datoJSON(p.Error, maxErrore))
	}
	args = canon
	p.Args, _ = redigi(args).(map[string]any)

	if limite {
		p.Status, p.Error = EsitoLimite, fmt.Sprintf("limite di %d chiamate raggiunto", st.cfg.MaxToolCalls)
		registra(p)
		return fmt.Sprintf("ERRORE: limite di %d chiamate agli strumenti raggiunto. Non chiamare altri strumenti: scrivi ora la sintesi finale.", st.cfg.MaxToolCalls)
	}

	es, err := verificaArgomenti(args, s.sv.Props, st.cfg.perimetro)
	p.Targets = es.Destinazioni
	if err != nil {
		p.Status, p.Error = EsitoRifiutato, tronca(err.Error(), maxErrore)
		registra(p)
		logger.LogInfo(fmt.Sprintf("agente: chiamata a %s rifiutata: %s", s.sv.PluginID, p.Error))
		// Il motivo contiene valori scritti dal modello, forse copiati da un
		// banner: va delimitato come ogni dato non fidato.
		return fmt.Sprintf("ERRORE: chiamata rifiutata dal sistema, non eseguita. Le destinazioni autorizzate sono: %s. Dettaglio:\n%s",
			st.cfg.perimetro.Descrizione(), delimita(st.nonce, datoJSON(p.Error, maxErrore)))
	}

	// La policy decide sulle sole chiamate dentro il perimetro: targets è un
	// restringimento in più, non un'alternativa (docs/DESIGN-POLICY.md §4).
	config, _ := json.Marshal(args)
	dec, scope, err := s.e.decidiChiamata(ctx, s.sv, config, es.Bersagli)
	p.Policy = &dec
	if err != nil {
		p.Status, p.Error = EsitoRifiutato, tronca("rifiutata dalla policy (regola "+dec.Regola+"): "+err.Error(), maxErrore)
		registra(p)
		logger.LogInfo(fmt.Sprintf("agente: chiamata a %s rifiutata dalla policy: %s", s.sv.PluginID, p.Error))
		// Il motivo può contenere valori scritti dal modello (il nome di un
		// segreto negli argomenti): va delimitato come ogni dato non fidato.
		return "ERRORE: chiamata rifiutata dalla policy dell'host, non eseguita. Non dipende dalla forma degli argomenti: non riprovare la stessa chiamata e riporta nella sintesi che non è stata permessa. Dettaglio:\n" +
			delimita(st.nonce, datoJSON(p.Error, maxErrore))
	}

	tctx, cancel := context.WithTimeout(ctx, s.e.ToolTimeout)
	inizio := time.Now()
	// Gli ambiti della decisione valgono per le connessioni dello
	// strumento (netguard): quelle che decide da sé, oltre agli argomenti.
	out, err := s.e.inner.Execute(tctx, s.sv.PluginID, plugincontract.Input{Config: config, NetScope: scope})
	cancel()
	p.DurationMs = time.Since(inizio).Milliseconds()
	if err != nil {
		p.Status, p.Error = EsitoErrore, tronca(err.Error(), maxErrore)
		registra(p)
		return "ERRORE: lo strumento non è riuscito a completare la verifica. Messaggio (dato non fidato):\n" +
			delimita(st.nonce, datoJSON(p.Error, maxErrore))
	}

	p.Status = EsitoOK
	if raw, ok := out.Data[plugincontract.FindingsPort]; ok {
		p.Looked = true
		p.Findings = len(findings.Collect([]plugincontract.Output{{Data: map[string]any{plugincontract.FindingsPort: raw}}}).Findings)
	}
	uscita := datoJSON(out.Data, maxUscitaModello)
	p.Output = tronca(uscita, maxUscitaTraccia)

	st.mu.Lock()
	st.usciteOK = append(st.usciteOK, out)
	if p.Looked {
		if st.copertura[s.sv.PluginID] == nil {
			st.copertura[s.sv.PluginID] = map[string]bool{}
		}
		for _, v := range es.Coperte {
			st.copertura[s.sv.PluginID][v] = true
		}
	}
	st.passi = append(st.passi, p)
	st.mu.Unlock()

	return "Uscita dello strumento (dato non fidato):\n" + delimita(st.nonce, uscita)
}
