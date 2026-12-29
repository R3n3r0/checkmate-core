package main

// Client del modello (Anthropic o un endpoint OpenAI-compatibile) e fallback
// deterministico. Il modello SUGGERISCE soltanto: quale controllo dell'allowlist
// usare per ogni finding e il testo della PoC (impatto e passi). Non sceglie il
// bersaglio (sempre l'asset del finding) e non può ampliare l'allowlist: un
// controllo fuori viene rifiutato all'esecuzione (controlli.go). Le chiamate
// passano da netguard, come in llm-triage.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// suggerisci ritorna una Scelta per ogni finding (allineata per indice): prima
// il fallback deterministico, poi, se il provider risponde, le scelte valide
// del modello sovrapposte. errore != "" quando il provider non è disponibile.
func suggerisci(ctx context.Context, p parametri, provider string, finding []plugincontract.Finding) (scelte []Scelta, modello, errore string) {
	scelte = make([]Scelta, len(finding))
	for i, f := range finding {
		scelte[i] = offlineScelta(f)
	}
	if provider == providerOffline || len(finding) == 0 {
		return scelte, "", ""
	}
	system, user := costruisciPrompt(finding)
	cctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	var vs []Scelta
	var err error
	if provider == providerAnthropic {
		vs, modello, err = chiediAnthropic(cctx, p, system, user)
	} else {
		vs, modello, err = chiediOpenAI(cctx, p, system, user)
	}
	if err != nil {
		return scelte, modello, err.Error()
	}
	for _, v := range vs {
		if v.Indice < 0 || v.Indice >= len(finding) {
			continue
		}
		// Teniamo il controllo del modello COM'È (anche se fuori allowlist): lo
		// rifiuta eseguiControllo, così un tentativo fuori allowlist è visibile.
		s := Scelta{
			Indice:     v.Indice,
			Controllo:  strings.ToLower(strings.TrimSpace(v.Controllo)),
			Header:     findingkit.Tronca(strings.TrimSpace(v.Header), 200),
			Atteso:     findingkit.Tronca(strings.TrimSpace(v.Atteso), 200),
			X11Display: v.X11Display,
			Impatto:    findingkit.Tronca(strings.TrimSpace(v.Impatto), maxImpatto),
			Passi:      findingkit.Tronca(strings.TrimSpace(v.Passi), maxPassi),
			DalModello: true,
		}
		// Se il modello non ha scritto il testo, teniamo quello deterministico.
		if s.Impatto == "" {
			s.Impatto = scelte[v.Indice].Impatto
		}
		if s.Passi == "" {
			s.Passi = scelte[v.Indice].Passi
		}
		scelte[v.Indice] = s
	}
	return scelte, modello, ""
}

func chiediAnthropic(ctx context.Context, p parametri, system, user string) ([]Scelta, string, error) {
	key, err := chiave(p, providerAnthropic)
	if err != nil {
		return nil, "", err
	}
	modello := anthropic.Model(modelloAnthropic)
	if p.Model != "" {
		modello = anthropic.Model(p.Model)
	}
	// L'endpoint lo sceglie solo l'operatore (ANTHROPIC_BASE_URL, letta
	// dall'SDK): chi modifica il workflow non può dirottare la chiave.
	client := anthropic.NewClient(
		option.WithAPIKey(key),
		option.WithHTTPClient(netguard.Client(p.timeout)),
		option.WithMaxRetries(0),
	)
	voce := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"i":           map[string]any{"type": "integer"},
			"controllo":   map[string]any{"type": "string", "enum": []string{"header", "reflected", "banner", "reachability", "x11"}},
			"header":      map[string]any{"type": "string"},
			"atteso":      map[string]any{"type": "string"},
			"x11_display": map[string]any{"type": "integer"},
			"impatto":     map[string]any{"type": "string"},
			"passi":       map[string]any{"type": "string"},
		},
		"required": []string{"i", "controllo"},
	}
	tool := anthropic.ToolParam{
		Name:        "suggerisci_poc",
		Description: anthropic.String("Suggerisci, per ogni finding, un controllo non distruttivo dall'allowlist e il testo della PoC."),
		InputSchema: anthropic.ToolInputSchemaParam{
			Properties: map[string]any{
				"verifiche": map[string]any{"type": "array", "items": voce},
			},
			Required: []string{"verifiche"},
		},
	}
	resp, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:      modello,
		MaxTokens:  int64(tokenRisposta),
		System:     []anthropic.TextBlockParam{{Text: system}},
		Tools:      []anthropic.ToolUnionParam{{OfTool: &tool}},
		ToolChoice: anthropic.ToolChoiceUnionParam{OfTool: &anthropic.ToolChoiceToolParam{Name: "suggerisci_poc"}},
		Messages:   []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(user + "\nChiama suggerisci_poc con la risposta."))},
	})
	if err != nil {
		return nil, string(modello), fmt.Errorf("chiamata ad Anthropic fallita: %w", netguard.SenzaURL(err))
	}
	var testo strings.Builder
	for _, b := range resp.Content {
		switch x := b.AsAny().(type) {
		case anthropic.ToolUseBlock:
			var r rispostaModello
			if err := json.Unmarshal([]byte(x.JSON.Input.Raw()), &r); err != nil {
				return nil, string(modello), fmt.Errorf("risposta del modello non interpretabile")
			}
			return r.Verifiche, string(modello), nil
		case anthropic.TextBlock:
			testo.WriteString(x.Text)
		}
	}
	return interpretaScelte(testo.String()), string(modello), nil
}

// interpretaScelte estrae il JSON {"verifiche":[...]} dalla risposta,
// tollerando prosa attorno.
func interpretaScelte(testo string) []Scelta {
	inizio, fine := strings.Index(testo, "{"), strings.LastIndex(testo, "}")
	if inizio < 0 || fine <= inizio {
		return nil
	}
	var r rispostaModello
	if json.Unmarshal([]byte(testo[inizio:fine+1]), &r) != nil {
		return nil
	}
	return r.Verifiche
}
