package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	legami "go-va-continous-scanner/plugins/segreti"
	"go-va-continous-scanner/plugins/xform"
)

// risolviHost legge l'host dalla config o dalla porta host (stringa, oggetto
// con host_path, oggetto con un campo host).
func risolviHost(cfg config, dati map[string]any) (string, error) {
	h := strings.TrimSpace(cfg.Host)
	if h == "" {
		v, ok := xform.SoloValore(dati, "host")
		if !ok {
			return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
		}
		if p := strings.TrimSpace(cfg.HostPath); p != "" {
			got, trovato := xform.Lookup(v, p)
			if !trovato {
				return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
			v = got
		} else if m, ok := v.(map[string]any); ok {
			hv, ok := m["host"].(string)
			if !ok {
				return "", fmt.Errorf("l'host in ingresso e' un oggetto senza campo host: indica host_path")
			}
			v = hv
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("l'host in ingresso non e' una stringa: indica host_path")
		}
		h = strings.TrimSpace(s)
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return "", fmt.Errorf("host vuoto")
	}
	if len(h) > 253 || !hostValido.MatchString(h) {
		return "", fmt.Errorf("host non valido: %q — ammessi hostname e IP", findingkit.Tronca(h, 80))
	}
	return h, nil
}

func (sshhostinventory) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	host, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	// La password arriva al server: deve essere legata all'host. Chiave e
	// passphrase no, il server riceve solo una firma.
	if n := strings.TrimSpace(cfg.PasswordEnv); n != "" {
		if err := legami.Legato(n, host); err != nil {
			return plugincontract.Output{}, fmt.Errorf("password_env: %w", err)
		}
	}
	o, err := preparaOpzioni(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}

	// Connessione, al massimo sedici comandi (con il ripiego su /proc/net) e la
	// fonte EOL.
	totale := o.timeout + 16*o.timeoutCmd + attesaEOL + 5*time.Second
	ctx, cancel := context.WithTimeout(ctx, totale)
	defer cancel()

	inv, err := Inventaria(ctx, host, o)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !cfg.SaltaEOL {
		valutaEOL(ctx, inv, cfg.FonteEOL == "online")
	}

	righe, fs := Valuta(host, inv, o)
	completo, motivo := inv.Completo(o)
	if !completo {
		inv.Avvisi = append(inv.Avvisi, "uscita findings non emessa: "+motivo)
	}
	dati := map[string]any{"facts": inv.fatti(host, o)}
	if inv.Pacchetti != nil {
		dati["packages"] = inv.uscitaPacchetti(host, cfg.NomiOSV)
	}
	if inv.Ascolto != nil {
		dati["listening"] = inv.porteAscolto()
	}
	if completo {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}
