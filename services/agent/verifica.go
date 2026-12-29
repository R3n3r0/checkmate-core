package agent

import (
	"fmt"
	"sort"

	"go-va-continous-scanner/services/policy"
)

// valoriStringa raccoglie i valori stringa di un argomento-bersaglio: una
// stringa (anche con più voci separate da virgole o spazi, come accettano
// alcuni plugin) o una lista di stringhe. Qualunque altro tipo è un errore:
// un bersaglio che non si sa leggere non si sa nemmeno validare.
func valoriStringa(k string, v any) ([]string, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		return splitVoci(x), nil
	case []any:
		var out []string
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("l'argomento %q deve contenere solo stringhe", k)
			}
			out = append(out, splitVoci(s)...)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("l'argomento %q deve essere una stringa o una lista di stringhe", k)
	}
}

// esitoArgomenti è il risultato della verifica degli argomenti.
type esitoArgomenti struct {
	// Coperte sono le voci esatte del perimetro indicate dalla chiamata.
	Coperte []string
	// Destinazioni sono tutte le destinazioni lette dagli argomenti, come
	// le ha scritte il modello (per la traccia).
	Destinazioni []string
	// Bersagli sono le stesse destinazioni ridotte da estraiDestinazione
	// all'host, all'indirizzo o alla rete che il perimetro ha confrontato:
	// sono i bersagli della richiesta di policy (per un indirizzo email,
	// il dominio).
	Bersagli []string
}

// verificaArgomenti controlla gli argomenti di una tool call: solo proprietà
// esposte, ogni bersaglio dentro il perimetro, almeno un bersaglio indicato.
// Gli oggetti annidati vengono visitati: una chiave-bersaglio conta a
// qualunque profondità.
func verificaArgomenti(args map[string]any, props []proprietaStrumento, per *Perimetro) (esitoArgomenti, error) {
	var es esitoArgomenti
	ammesse := map[string]bool{}
	dichiarati := map[string]string{}
	for _, p := range props {
		ammesse[p.Nome] = true
		for d, tipo := range p.Dichiarati {
			if _, visto := dichiarati[d]; !visto {
				dichiarati[d] = tipo
			}
		}
	}
	nomi := make([]string, 0, len(args))
	for k := range args {
		nomi = append(nomi, k)
	}
	sort.Strings(nomi)
	for _, k := range nomi {
		if !ammesse[k] {
			return es, fmt.Errorf("argomento %q non previsto dallo strumento", k)
		}
	}
	coperte := map[string]bool{}
	var visita func(k string, v any) error
	visita = func(k string, v any) error {
		tipo, dichiarato := dichiarati[k]
		if !dichiarato {
			tipo = policy.TipoDelCampo(k)
		}
		if policy.CampoBersaglio(k) || dichiarato {
			valori, err := valoriStringa(k, v)
			if err != nil {
				return err
			}
			for _, val := range valori {
				d, err := estraiDestinazione(val, tipo)
				if err != nil {
					return fmt.Errorf("argomento %q: %v", k, err)
				}
				voce, ok := per.Ammette(d)
				if !ok {
					return fmt.Errorf("destinazione %q (argomento %q) fuori dal perimetro autorizzato", val, k)
				}
				es.Destinazioni = append(es.Destinazioni, val)
				if d.Rete.IsValid() {
					es.Bersagli = append(es.Bersagli, d.Rete.String())
				} else {
					es.Bersagli = append(es.Bersagli, d.Host)
				}
				if voce != "" {
					coperte[voce] = true
				}
			}
			return nil
		}
		switch x := v.(type) {
		case map[string]any:
			sub := make([]string, 0, len(x))
			for kk := range x {
				sub = append(sub, kk)
			}
			sort.Strings(sub)
			for _, kk := range sub {
				if isChiaveBloccata(kk) {
					return fmt.Errorf("argomento %q.%q non ammesso", k, kk)
				}
				if err := visita(kk, x[kk]); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range x {
				if err := visita(k+"[]", e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, k := range nomi {
		if err := visita(k, args[k]); err != nil {
			return es, err
		}
	}
	if len(es.Destinazioni) == 0 {
		return es, fmt.Errorf("nessuna destinazione negli argomenti: indica l'host, la URL o il dominio da verificare")
	}
	for v := range coperte {
		es.Coperte = append(es.Coperte, v)
	}
	sort.Strings(es.Coperte)
	return es, nil
}

// redigi copia gli argomenti per la traccia sostituendo i valori delle
// chiavi segrete.
func redigi(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if isChiaveSegreta(k) {
				out[k] = "[redatto]"
				continue
			}
			out[k] = redigi(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = redigi(e)
		}
		return out
	default:
		return v
	}
}
