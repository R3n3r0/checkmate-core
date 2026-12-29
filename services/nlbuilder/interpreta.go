package nlbuilder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/pluginhost"
)

// propostaLLM è la risposta del modello.
type propostaLLM struct {
	Name  string `json:"name"`
	Nodes []struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		PluginID   string `json:"plugin_id"`
		ConfigJSON any    `json:"config_json"`
	} `json:"nodes"`
	Edges []dto.EdgeCreateDTO `json:"edges"`
	Cron  string              `json:"cron"`
	Notes string              `json:"notes"`
}

var chiaveNodo = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// interpreta legge la risposta e la verifica: ritorna la richiesta di
// creazione, il cron, le note e gli errori (vuoti = bozza valida).
func (b *Builder) interpreta(testo, richiesta string, ammessi map[string]pluginhost.Entry) (dto.WorkflowCreateRequest, string, string, []string) {
	var req dto.WorkflowCreateRequest
	var p propostaLLM
	if err := json.Unmarshal([]byte(estraiJSON(testo)), &p); err != nil {
		return req, "", "", []string{"la risposta non è un oggetto JSON valido con name, nodes, edges, cron e notes"}
	}
	req.Name = tronca(pulisciRiga(p.Name), maxNomeNodo)
	if req.Name == "" {
		req.Name = "Bozza da descrizione"
	}
	note := tronca(p.Notes, maxNote)
	cron := strings.TrimSpace(p.Cron)

	var errori []string
	add := func(format string, a ...any) { errori = append(errori, fmt.Sprintf(format, a...)) }
	switch {
	case len(p.Nodes) == 0:
		add("la bozza non ha nodi")
	case len(p.Nodes) > MaxNodi:
		add("%d nodi: al massimo %d", len(p.Nodes), MaxNodi)
	}
	if len(p.Edges) > MaxEdge {
		add("%d edge: al massimo %d", len(p.Edges), MaxEdge)
	}
	if len(errori) > 0 {
		return req, cron, note, errori
	}

	for _, n := range p.Nodes {
		nd := dto.NodeCreateDTO{Key: strings.TrimSpace(n.Key), Name: tronca(pulisciRiga(n.Name), maxNomeNodo), PluginID: strings.TrimSpace(n.PluginID)}
		if !chiaveNodo.MatchString(nd.Key) {
			add("nodo %q: key non valida (1-40 fra lettere, cifre, - e _)", tronca(n.Key, 40))
		}
		e, ok := ammessi[nd.PluginID]
		if !ok {
			add("nodo %q: plugin_id %q non è nel catalogo", nd.Key, tronca(nd.PluginID, 80))
		} else if nd.Name == "" {
			nd.Name = e.Manifest.Name
		}
		cfg, err := configNodo(n.ConfigJSON)
		if err != nil {
			add("nodo %q: config_json %v", nd.Key, err)
			cfg = json.RawMessage(`{}`)
		}
		nd.Config = cfg
		req.Nodes = append(req.Nodes, nd)
	}
	for _, e := range p.Edges {
		req.Edges = append(req.Edges, dto.EdgeCreateDTO{
			FromKey: strings.TrimSpace(e.FromKey), FromPort: strings.TrimSpace(e.FromPort),
			ToKey: strings.TrimSpace(e.ToKey), ToPort: strings.TrimSpace(e.ToPort),
		})
	}
	for _, e := range req.Edges {
		if e.FromKey == "" || e.FromPort == "" || e.ToKey == "" || e.ToPort == "" {
			add("edge con from_key, from_port, to_key o to_port vuoto")
			break
		}
	}

	// Controlli propri prima del validatore del flow: bersagli e segreti
	// valgono anche per una config che il plugin accetterebbe.
	for _, nd := range req.Nodes {
		errori = append(errori, controllaConfig(nd, richiesta, ammessi[nd.PluginID].Manifest.ConfigSchema)...)
	}
	if cron != "" {
		if len(cron) > 100 {
			add("cron troppo lungo")
		} else if b.Cron != nil {
			if err := b.Cron(cron); err != nil {
				add("cron: %v", err)
			}
		}
	}
	if len(errori) == 0 {
		if err := b.Validatore.ValidaBozza(&req); err != nil {
			add("%v", err)
		}
	}
	return req, cron, note, errori
}

// estraiJSON toglie l'eventuale recinto ```json``` del modo testo.
func estraiJSON(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```json")
		s = strings.TrimPrefix(s, "```")
		if i := strings.LastIndex(s, "```"); i >= 0 {
			s = s[:i]
		}
	}
	if i, j := strings.Index(s, "{"), strings.LastIndex(s, "}"); i >= 0 && j > i {
		s = s[i : j+1]
	}
	return s
}

// configNodo accetta la config come stringa JSON (structured output) o, con
// JSON mode, come oggetto: deve essere un oggetto entro maxConfigNodo.
func configNodo(v any) (json.RawMessage, error) {
	var raw []byte
	switch c := v.(type) {
	case nil:
		return json.RawMessage(`{}`), nil
	case string:
		if strings.TrimSpace(c) == "" {
			return json.RawMessage(`{}`), nil
		}
		raw = []byte(c)
	case map[string]any:
		raw, _ = json.Marshal(c)
	default:
		return nil, errors.New("deve essere un oggetto JSON")
	}
	if len(raw) > maxConfigNodo {
		return nil, fmt.Errorf("oltre %d KiB", maxConfigNodo>>10)
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errors.New("non è un oggetto JSON")
	}
	out, _ := json.Marshal(m)
	return out, nil
}

// pulisciRiga riduce un nome a una riga senza caratteri di controllo.
func pulisciRiga(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
