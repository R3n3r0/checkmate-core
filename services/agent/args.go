package agent

import (
	"encoding/json"
	"strings"

	"go-va-continous-scanner/services/policy/nodo"
)

// Gli argomenti di una tool call sono la config del plugin, scritta dal
// modello. Qui si decide quali proprietà dello schema il modello può usare,
// quali indicano un bersaglio (e vanno confrontate col perimetro) e quali
// contengono segreti da non riportare nella traccia.

// Un argomento indica un bersaglio se il suo nome è nel vocabolario di
// policy.CampoBersaglio (host, url, domain, smtp_host, base_url...) oppure se
// lo schema del plugin lo dichiara con "x-target".

// chiaviCanoniche riporta le chiavi degli argomenti ai nomi dello schema del
// plugin (nodo.ChiaviCanoniche), a ogni livello; args non si tocca. Uno
// schema assente o che non si legge lascia gli argomenti come sono.
func chiaviCanoniche(args map[string]any, schema json.RawMessage) (map[string]any, error) {
	var sc map[string]any
	if len(schema) == 0 || json.Unmarshal(schema, &sc) != nil || sc == nil {
		return args, nil
	}
	out, cambiata, err := nodo.ChiaviCanonicheDi(args, sc)
	if err != nil || !cambiata {
		return args, err
	}
	m, _ := out.(map[string]any)
	return m, nil
}

// isChiaveBloccata dice se la proprietà è esclusa dallo schema mostrato al
// modello, e quindi rifiutata negli argomenti:
//   - *_path selezionano un campo del dato in ingresso, che l'agente non passa;
//   - *_env e *_file nominano variabili d'ambiente e file: il modello non
//     deve poter scegliere quale segreto o quale file il plugin legge;
//   - password, token, segreti e chiavi: le credenziali non le sceglie il modello.
func isChiaveBloccata(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"_path", "_env", "_file", "_dir"} {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	return isChiaveSegreta(k)
}

// isChiaveSegreta riconosce i nomi di proprietà che contengono credenziali:
// i loro valori non finiscono mai nella traccia.
func isChiaveSegreta(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "credential", "private", "community", "communities", "auth"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}
