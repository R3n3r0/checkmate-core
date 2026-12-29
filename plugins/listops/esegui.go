package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/xform"
)

// chiaveDi estrae il valore di confronto di un elemento.
func chiaveDi(el any, campo string) string {
	if campo == "" {
		return xform.ToString(el)
	}
	v, _ := xform.Lookup(el, campo)
	return xform.ToString(v)
}

// valoreDi estrae il valore grezzo di un elemento, per sort.
func valoreDi(el any, campo string) any {
	if campo == "" {
		return el
	}
	v, _ := xform.Lookup(el, campo)
	return v
}

func (l listops) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if len(in.Config) > 0 {
		if err := json.Unmarshal(in.Config, &cfg); err != nil {
			return plugincontract.Output{}, fmt.Errorf("config non valida: %w", err)
		}
	}

	valore, ok := xform.SoloValore(in.Data, "in")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun dato in ingresso")
	}
	if cfg.Path != "" {
		v, trovato := xform.Lookup(valore, cfg.Path)
		if !trovato {
			return plugincontract.Output{}, fmt.Errorf("percorso %q non presente", cfg.Path)
		}
		valore = v
	}
	lista, ok := valore.([]any)
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("il dato non e' una lista")
	}

	var risultato any
	switch cfg.Op {
	case "where":
		// Filtra la lista PRIMA di iterarla: senza, si sarebbe costretti a
		// percorrere ogni elemento per poi scartarlo a valle.
		cond := xform.Condizione{Path: cfg.Chiave, Op: cfg.Confronto, Value: cfg.Valore}
		out := []any{}
		for _, el := range lista {
			ok, err := cond.Valuta(el)
			if err != nil {
				return plugincontract.Output{}, err
			}
			if ok {
				out = append(out, el)
			}
		}
		risultato = out
	case "select":
		// Proiezione su una o piu' colonne. Con una sola colonna si ottiene una
		// lista di valori semplici, che e' cio' che serve per darla in pasto a
		// un nodo che vuole un valore per volta.
		if len(cfg.Campi) == 0 {
			return plugincontract.Output{}, fmt.Errorf("select richiede almeno una colonna")
		}
		out := []any{}
		for _, el := range lista {
			if len(cfg.Campi) == 1 {
				for _, path := range cfg.Campi {
					v, _ := xform.Lookup(el, path)
					out = append(out, v)
				}
				continue
			}
			ridotto := map[string]any{}
			for nome, path := range cfg.Campi {
				if v, trovato := xform.Lookup(el, path); trovato {
					ridotto[nome] = v
				}
			}
			out = append(out, ridotto)
		}
		risultato = out
	case "count":
		risultato = len(lista)
	case "dedup":
		visti := map[string]bool{}
		out := []any{}
		for _, el := range lista {
			k := chiaveDi(el, cfg.Chiave)
			if visti[k] {
				continue
			}
			visti[k] = true
			out = append(out, el)
		}
		risultato = out
	case "sort":
		out := append([]any{}, lista...)
		// Numeri per valore, gravità per rango, il resto come testo: sullo
		// score di risk-score l'ordine testuale metterebbe 15.75 prima di 9.
		sort.SliceStable(out, func(i, j int) bool {
			c := xform.Confronta(valoreDi(out[i], cfg.Chiave), valoreDi(out[j], cfg.Chiave))
			if cfg.Discendente {
				return c > 0
			}
			return c < 0
		})
		risultato = out
	case "reverse":
		out := make([]any, 0, len(lista))
		for i := len(lista) - 1; i >= 0; i-- {
			out = append(out, lista[i])
		}
		risultato = out
	case "slice":
		da, a := cfg.Da, cfg.A
		if da < 0 {
			da = 0
		}
		if da > len(lista) {
			da = len(lista)
		}
		if a <= 0 || a > len(lista) {
			a = len(lista)
		}
		if a < da {
			a = da
		}
		risultato = append([]any{}, lista[da:a]...)
	default:
		return plugincontract.Output{}, fmt.Errorf("operazione non supportata: %q (usa where|select|dedup|sort|reverse|slice|count)", cfg.Op)
	}

	render, _ := json.Marshal(map[string]any{"op": cfg.Op, "risultato": risultato})
	return plugincontract.Output{Data: map[string]any{"out": risultato}, Render: render}, nil
}
