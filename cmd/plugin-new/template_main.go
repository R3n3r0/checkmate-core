package main

var mainTmpl = mustTemplate("main.go", `// [[.Name]] è un plugin di checkmate generato da cmd/plugin-new.
//
// TODO: descrivi in due righe cosa controlla e perché.
//
// Lo stesso sorgente compila nei due runtime:
//
//	CGO_ENABLED=0 go build -o plugins/bin/[[.BinName]] ./[[.Dir]]            # subprocess (isolato)
//	go build -buildmode=plugin -o plugins/bin/[[.BinName]].so ./[[.Dir]]     # .so (in-process, solo fidato e firmato)
//
// In modalità subprocess stdout è riservato al protocollo: i log vanno su
// stderr. La guida è in docs/plugin-dev/.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"[[.Module]]/plugincontract"
	"[[.Module]]/plugincontract/serve"
)

// Tetti agli input. Un valore fuori scala si rifiuta con un errore, non si
// riduce in silenzio: chi ha scritto il workflow deve sapere cosa ottiene.
const (
	defaultTimeoutMs = 5000
	maxTimeoutMs     = 60000
	// maxTargetLen è la lunghezza massima di un hostname DNS.
	maxTargetLen = 253
)

// targetRe ammette hostname, IPv4 e IPv6: lettere, cifre, punti, trattini e
// due punti, a partire da una lettera, una cifra o i due punti (per "::1").
// Mai da un trattino: un valore come "-oN /etc/passwd" arrivato da una riga
// di CSV non deve passare, perché se un giorno il bersaglio finisce nella
// riga di comando di uno strumento sarebbe letto come un'opzione.
var targetRe = regexp.MustCompile(`+"`"+`^[A-Za-z0-9:][A-Za-z0-9._:-]*$`+"`"+`)

// config è la configurazione del nodo. configSchema descrive la stessa
// struttura in JSON Schema: è da lì che la console genera il form.
type config struct {
	// Target è il bersaglio. Vuoto = preso dalla porta di ingresso "target".
	Target string `+"`"+`json:"target"`+"`"+`
	// TimeoutMs limita l'intera esecuzione. 0 = defaultTimeoutMs.
	TimeoutMs int `+"`"+`json:"timeout_ms"`+"`"+`
}

const configSchema = `+"`"+`{
  "type": "object",
  "properties": {
    "target":     {"type": "string",  "title": "Bersaglio", "description": "IP o hostname. Vuoto = preso dal nodo a monte"},
    "timeout_ms": {"type": "integer", "title": "Timeout (ms)", "default": 5000, "minimum": 1, "maximum": 60000}
  }
}`+"`"+`

type plugin struct{}

func (plugin) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:         "[[.Name]]",
		Version:      "0.1.0",
		APIVersion:   plugincontract.APIVersion,
		Category:     plugincontract.[[.CategoryConst]],
		Description:  "TODO: una riga su cosa fa il plugin.",
		ConfigSchema: json.RawMessage(configSchema),
		Inputs: []plugincontract.Port{
			{Name: "target", Type: plugincontract.TypeAny, Description: "Bersaglio (stringa), se non è in configurazione"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: plugincontract.TypeAny, Description: "target, status e detail del controllo"},
[[- if .Findings]]
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding da ricordare fra un run e l'altro"},
[[- end]]
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"target", "status", "detail"}},
		// Effects dichiara cosa fa il plugin fuori dal suo processo: la policy
		// e chi può lanciare il nodo dipendono da qui. TODO: tieni solo quelli
		// veri (docs/plugin-dev/02-contract.md, Effetti). Un bersaglio scelto
		// dalla config o dagli ingressi vuol dire net:public e net:private;
		// aggiungi intrusive, writes:external o secrets se servono, o usa
		// soltanto plugincontract.EffectNone per una trasformazione pura.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}

func (plugin) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	target, err := resolveTarget(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}

	// Il timeout del nodo arriva in ctx solo nel runtime .so: nel runtime
	// subprocess ctx non scade mai e l'host, allo scadere, uccide il
	// processo. Un timeout proprio permette di rispondere con un errore
	// leggibile invece di essere terminati.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	defer cancel()

	res, err := check(ctx, target)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("controllo di %s fallito: %w", target, err)
	}

	row := map[string]any{"target": target, "status": res.Status, "detail": res.Detail}
	data := map[string]any{"result": row}
[[- if .Findings]]
	// La lista va emessa anche vuota: per l'host un run riuscito senza
	// finding vuol dire "risolti", un'uscita assente "nessuna informazione".
	data[plugincontract.FindingsPort] = plugincontract.FindingsData(findingsFor(target, res))
[[- end]]

	render, err := json.Marshal(map[string]any{"rows": []map[string]any{row}})
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("render: %w", err)
	}
	return plugincontract.Output{Data: data, Render: render}, nil
}

// checkResult è l'esito del controllo.
type checkResult struct {
	Status string
	Detail string
}

// check è il controllo vero e proprio.
//
// TODO: implementalo. Deve:
//   - rispettare ctx (per le connessioni: net.Dialer.DialContext,
//     http.NewRequestWithContext, exec.CommandContext);
//   - limitare quanto legge (io.LimitReader) e quanto produce;
//   - per le chiamate HTTP verso destinazioni scelte dall'utente passare da
//     plugins/netguard (vedi docs/plugin-dev/05-sandbox.md).
func check(ctx context.Context, target string) (checkResult, error) {
	if err := ctx.Err(); err != nil {
		return checkResult{}, err
	}
	return checkResult{Status: "ok", Detail: "TODO: controllo non ancora implementato"}, nil
}
[[- if .Findings]]

// findingsFor traduce l'esito in finding. L'identità di un finding è
// (Asset, Kind, Key): Key deve restare uguale da un run all'altro finché si
// parla della stessa cosa, ciò che cambia va in Title, Detail o Evidence.
// Vedi docs/plugin-dev/03-findings.md per i kind già in uso.
func findingsFor(target string, res checkResult) []plugincontract.Finding {
	// TODO: emetti un finding per ogni problema trovato, nessuno se va tutto bene.
	f := plugincontract.Finding{
		Asset:    target,
		Kind:     "[[.Name]]",
		Key:      "esempio",
		Severity: plugincontract.SeverityInfo,
		Title:    "Esempio di finding di [[.Name]]",
		Detail:   res.Detail,
		Evidence: map[string]any{"status": res.Status},
	}
	if !f.Normalize() {
		return nil
	}
	return []plugincontract.Finding{f}
}
[[- end]]

// parseConfig legge la config del nodo e applica default e tetti. L'host non
// valida la config contro configSchema: lo si fa qui. I campi sconosciuti
// sono un errore, così un refuso nel nome di un campo non passa inosservato.
func parseConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(bytes.TrimSpace(raw)) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return config{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	switch {
	case cfg.TimeoutMs == 0:
		cfg.TimeoutMs = defaultTimeoutMs
	case cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs:
		return config{}, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	return cfg, nil
}

// resolveTarget prende il bersaglio dalla config o, se vuoto, dalla porta di
// ingresso "target", e lo valida.
func resolveTarget(cfg config, data map[string]any) (string, error) {
	t := strings.TrimSpace(cfg.Target)
	if t == "" {
		v, ok := data["target"]
		if !ok {
			return "", fmt.Errorf("bersaglio mancante: indicalo in configurazione o collega la porta target")
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("la porta target deve ricevere una stringa, non %T", v)
		}
		t = strings.TrimSpace(s)
	}
	if t == "" || len(t) > maxTargetLen || !targetRe.MatchString(t) {
		return "", fmt.Errorf("bersaglio non valido: atteso un IP o un hostname")
	}
	return t, nil
}

// Plugin è il simbolo esportato usato dal runtime .so.
var Plugin plugincontract.Plugin = plugin{}

// main è usato dal runtime subprocess: avvia il loop stdio.
func main() { serve.Serve(Plugin) }
`)
