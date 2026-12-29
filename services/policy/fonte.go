package policy

import "strings"

// Fonte dà le regole con cui decidere: quelle delle variabili lette con
// getenv, più quelle che la fonte conosce da sé (services/policystore, le
// regole del DB). Chi decide la chiama a ogni nodo o chiamata, quindi deve
// costare una lettura in memoria.
type Fonte interface {
	Insieme(getenv func(string) string) *Insieme
}

// RegoleDa ritorna le regole della fonte f o, se f è nil, quelle delle sole
// variabili (DaAmbiente), come prima del passo 5: i test che non collegano
// uno store decidono così.
func RegoleDa(f Fonte, getenv func(string) string) *Insieme {
	if f == nil {
		return DaAmbiente(getenv)
	}
	return f.Insieme(getenv)
}

// DaAmbiente ricava le regole dalle variabili d'ambiente lette con getenv.
// Per ora solo PLUGIN_SECRET_TEAMS: una regola "nega" per ogni nome
// elencato, che esclude i team a cui è concesso. Le voci senza "@" si
// ignorano, come in segreti.AmmessoAlTeam; per lo stesso motivo una voce
// "NOME@" elenca il segreto senza concederlo a nessun team. getenv legge
// solo nomi di variabili di configurazione, mai i segreti.
func DaAmbiente(getenv func(string) string) *Insieme {
	i := &Insieme{}
	if getenv == nil {
		return i
	}
	pos := map[string]int{}
	for _, voce := range strings.Split(getenv(EnvSegretiTeam), ",") {
		n, t, ok := strings.Cut(strings.TrimSpace(voce), "@")
		if !ok {
			continue
		}
		n, t = strings.TrimSpace(n), strings.TrimSpace(t)
		k, visto := pos[n]
		if !visto {
			k = len(i.regole)
			pos[n] = k
			i.regole = append(i.regole, Regola{
				ID:      "env:" + EnvSegretiTeam + ":" + n,
				Team:    "*",
				Origine: OrigineEnv,
				Segreti: []string{n},
				Esito:   EsitoNega,
			})
		}
		i.regole[k].TranneTeam = append(i.regole[k].TranneTeam, t)
	}
	return i
}
